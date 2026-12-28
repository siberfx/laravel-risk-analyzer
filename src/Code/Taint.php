<?php

namespace Siberfx\RiskAnalyzer\Code;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;
use PhpParser\PrettyPrinter\Standard;

/**
 * Intra-procedural taint tracking.
 *
 * Follows user-controlled values (request input, superglobals, uploaded
 * file names...) through local variables inside a function body, so rules
 * can tell "user input reaches this sink" apart from "this sink receives a
 * value built at runtime" and from "this sink receives a literal".
 *
 * Branches, loops, switches and try/catch are followed separately and merged
 * where they meet, so a default set in one branch does not hide the input
 * another branch leaves behind.
 */
final class Taint
{
    private const array SUPERGLOBALS = ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES', '_SERVER'];

    /** Request methods that hand back raw user input. */
    private const array SOURCE_METHODS = [
        'all', 'collect', 'cookie', 'except', 'fullurl', 'fullurlwithquery', 'get', 'getcontent', 'getpayload',
        'getrequesturi', 'header', 'input', 'json', 'keys', 'only', 'path', 'post', 'query', 'route', 'safe',
        'segment', 'segments', 'server', 'str', 'string', 'url', 'useragent', 'validated', 'host', 'gethost',
        // Symfony and Yii2
        'toarray', 'getbodyparam', 'getbodyparams', 'getqueryparam', 'getqueryparams', 'getrawbody', 'geturl', 'getheaders', 'getcookies',
    ];

    /** Methods that hand back user input whatever object they are called on. */
    private const array UNIVERSAL_SOURCE_METHODS = [
        'getclientoriginalname', 'getclientoriginalextension', 'getclientmimetype', 'getclientoriginalpath',
    ];

    /** Functions whose return value is safe in every sink. */
    private const array SANITIZERS = [
        'intval', 'floatval', 'boolval', 'abs', 'count', 'strlen', 'mb_strlen', 'is_numeric', 'is_int', 'is_string',
        'is_array', 'is_null', 'isset', 'empty', 'in_array', 'array_key_exists', 'ctype_digit', 'ctype_alnum',
        'ctype_alpha', 'md5', 'sha1', 'hash', 'hash_hmac', 'crc32', 'password_hash', 'password_verify', 'uniqid',
        'urlencode', 'rawurlencode', 'bin2hex', 'base64_encode', 'preg_match',
        'str_contains', 'str_starts_with', 'str_ends_with', 'max', 'min', 'round', 'floor', 'ceil', 'now', 'today',
        'csrf_token', 'route', 'url', 'asset', 'config', 'env', 'app', 'auth', 'trans', '__',
    ];

    /** Functions that only protect some sinks => the sinks they protect. */
    private const array PARTIAL_SANITIZERS = [
        'e' => [Sink::Html],
        'htmlspecialchars' => [Sink::Html],
        'htmlentities' => [Sink::Html],
        'strip_tags' => [Sink::Html],
        'escapeshellarg' => [Sink::Shell],
        'escapeshellcmd' => [Sink::Shell],
        'basename' => [Sink::Path, Sink::Url],
        'json_encode' => [Sink::Html, Sink::Path, Sink::Url, Sink::Code],
    ];

    /** filter_var() filters that let dangerous characters through => the sinks they do protect. Others are safe. */
    private const array PARTIAL_FILTERS = [
        'FILTER_DEFAULT' => [],
        'FILTER_UNSAFE_RAW' => [],
        'FILTER_VALIDATE_URL' => [Sink::Path],
        'FILTER_SANITIZE_URL' => [],
        'FILTER_VALIDATE_EMAIL' => [Sink::Path, Sink::Html, Sink::Url, Sink::Code],
        'FILTER_SANITIZE_EMAIL' => [Sink::Path, Sink::Html, Sink::Url, Sink::Code],
        'FILTER_SANITIZE_STRING' => [Sink::Html],
        'FILTER_SANITIZE_SPECIAL_CHARS' => [Sink::Html],
        'FILTER_SANITIZE_FULL_SPECIAL_CHARS' => [Sink::Html],
        'FILTER_SANITIZE_ADD_SLASHES' => [],
    ];

    /** Checks that only pass for harmless values. */
    private const array SAFE_CHECKS = [
        'is_numeric', 'is_int', 'is_integer', 'is_float', 'is_bool', 'is_null', 'ctype_digit', 'ctype_alnum', 'ctype_alpha', 'ctype_xdigit',
    ];

    /** Request methods that return every submitted field. */
    private const array UNFILTERED = ['all', 'input', 'post', 'json', 'except', 'collect', 'getpayload'];

    /** Methods of an uploaded file that return something the server made up. */
    private const array SAFE_FILE_METHODS = [
        'getrealpath', 'getpathname', 'getfilename', 'hashname', 'guessextension', 'extension', 'getmimetype', 'getsize', 'temporaryurl', 'store', 'storepublicly',
    ];

    /** Methods of a Livewire component that return its public properties. */
    private const array PROPERTY_METHODS = ['all', 'only', 'except', 'validate', 'validateonly', 'pull'];

    /** Fluent methods that end a tainted chain with a safe value. */
    private const array SANITIZING_METHODS = [
        'tointeger', 'tofloat', 'toboolean', 'isempty', 'isnotempty', 'length', 'count', 'has', 'filled',
        'boolean', 'integer', 'float', 'date', 'enum', 'exists', 'missing', 'ismethod', 'is', 'contains',
        'startswith', 'endswith', 'hash', 'ip', 'user', 'method', 'wantsjson', 'ajax', 'expectsjson', 'issecure',
    ];

    /** @var list<FlowState> one per nested function */
    private array $scopes = [];

    /**
     * The branching statements being walked, innermost last.
     *
     * @var list<Branching>
     */
    private array $frames = [];

    /** @var list<?LivewireClass> the classes being walked, innermost last; null for other classes */
    private array $classes = [];

    private ?Standard $printer = null;

    public function __construct()
    {
        $this->reset();
    }

    public function reset(): void
    {
        $state = new FlowState;
        $state->requests['request'] = true;

        $this->scopes = [$state];
        $this->frames = [];
        $this->classes = [];
    }

    public function enterFunction(Node\FunctionLike $function): void
    {
        // Closures and arrow functions see the variables of the enclosing scope.
        $scope = $function instanceof Expr\Closure || $function instanceof Expr\ArrowFunction
            ? clone $this->state()
            : new FlowState;
        $scope->dead = false;

        foreach ($function->getParams() as $param) {
            if (! $param->var instanceof Expr\Variable || ! is_string($param->var->name)) {
                continue;
            }

            $name = $param->var->name;

            if ($name === 'request' || $this->isRequestType($param->type)) {
                $scope->requests[$name] = true;
            }
        }

        if ($function instanceof Stmt\ClassMethod && ($livewire = $this->livewire()) !== null) {
            foreach ($livewire->isMount($function) ? $livewire->url : $livewire->input as $property) {
                $scope->tainted['this->'.$property] = Sink::ALL;
            }

            foreach ($livewire->safe as $property) {
                $scope->dynamic['this->'.$property] = 0;
            }

            foreach ($livewire->inputParameters($function) as $parameter) {
                $scope->tainted[$parameter] = Sink::ALL;
            }
        }

        $this->scopes[] = $scope;
    }

    public function leaveFunction(): void
    {
        if (count($this->scopes) > 1) {
            array_pop($this->scopes);
        }
    }

    /**
     * Called before the children of $node are visited: taints foreach keys
     * and values of a tainted iterable, and starts each branch of an if,
     * switch, loop or try from the state it really begins with.
     */
    public function enter(Node $node): void
    {
        if ($node instanceof Stmt\ClassLike) {
            $this->classes[] = LivewireClass::from($node);
        }

        if ($node instanceof Stmt\Foreach_ && ($sinks = $this->taint($node->expr)) !== 0) {
            foreach ([$node->keyVar, $node->valueVar] as $target) {
                if ($target !== null) {
                    $this->markTargets($target, $sinks);
                }
            }
        }

        match (true) {
            $node instanceof Stmt\If_, $node instanceof Stmt\Switch_ => $this->openFrame($node, $node->cond),
            $node instanceof Stmt\TryCatch, $this->isLoop($node) => $this->openFrame($node),
            $node instanceof Stmt\ElseIf_ => $this->nextBranch($node->cond),
            $node instanceof Stmt\Else_ => $this->nextBranch(),
            $node instanceof Stmt\Case_ => $this->enterCase($node),
            $node instanceof Stmt\Catch_ => $this->enterCatch(),
            $node instanceof Stmt\Finally_ => $this->enterFinally(),
            default => null,
        };
    }

    /**
     * Called once the children of $node have been visited: records what an
     * assignment does (sinks inside the right-hand side still saw the old
     * state), applies what a condition proves about its variables, and
     * merges the branches of a finished statement.
     */
    public function leave(Node $node): void
    {
        if ($node instanceof Stmt\ClassLike) {
            array_pop($this->classes);
        }

        if ($node instanceof Expr\MethodCall && $this->livewire() !== null) {
            $this->validateProperties($node);
        }

        if ($node instanceof Expr\Assign || $node instanceof Expr\AssignRef) {
            $this->assign($node->var, $node->expr, append: false);
        } elseif ($node instanceof Expr\AssignOp) {
            $this->assign($node->var, $node->expr, append: true);
        }

        $frame = $this->frames[count($this->frames) - 1] ?? null;

        if ($frame !== null && $frame->condition === $node) {
            $this->leaveCondition($frame, $node);
        }

        match (true) {
            $node instanceof Stmt\Break_, $node instanceof Stmt\Continue_ => $this->jump($node->num),
            $this->endsPath($node) => $this->state()->dead = true,
            $node instanceof Stmt\If_ => $this->closeFrame(skippable: $node->else === null),
            $node instanceof Stmt\Switch_ => $this->closeFrame(skippable: ! array_any($node->cases, fn (Stmt\Case_ $case) => $case->cond === null)),
            $node instanceof Stmt\TryCatch => $node->finally === null ? $this->closeFrame(skippable: false) : array_pop($this->frames),
            $this->isLoop($node) => $this->closeFrame(skippable: ! $node instanceof Stmt\Do_),
            default => null,
        };
    }

    /**
     * $this->validate() checks the component's properties, and
     * $this->validateOnly('name') one of them.
     */
    private function validateProperties(Expr\MethodCall $node): void
    {
        $method = Ast::methodName($node);

        if (! $node->var instanceof Expr\Variable || $node->var->name !== 'this' || ! in_array($method, ['validate', 'validateonly'], true)) {
            return;
        }

        $only = Ast::arg($node, 0, 'field');

        foreach ($this->livewire()->input ?? [] as $property) {
            if ($method === 'validate' || ($only instanceof Scalar\String_ && $only->value === $property)) {
                $this->state()->validated['this->'.$property] = true;
            }
        }
    }

    /**
     * The Livewire class being walked, if it is one.
     */
    private function livewire(): ?LivewireClass
    {
        return $this->classes[count($this->classes) - 1] ?? null;
    }

    private function openFrame(Node $node, ?Expr $condition = null): void
    {
        $this->frames[] = new Branching($node, $this->current(), clone $this->state(), $condition);
    }

    private function closeFrame(bool $skippable): void
    {
        $frame = array_pop($this->frames);

        if ($frame !== null) {
            $this->setState(FlowState::join([$this->state(), ...$frame->exits, ...($skippable ? [$frame->base] : [])]));
        }
    }

    /**
     * The branch body runs when the condition holds; later branches, and the
     * code after an if without else, when it does not.
     */
    private function leaveCondition(Branching $frame, Expr $condition): void
    {
        $isSwitch = $frame->node instanceof Stmt\Switch_;
        $frame->condition = null;

        if ($isSwitch) {
            $frame->base = clone $this->state();

            return;
        }

        $frame->base = $this->assuming($condition, false, $this->state());
        $this->setState($this->assuming($condition, true, $this->state()));
    }

    /**
     * elseif / else: the previous branch is done, start again from the base.
     */
    private function nextBranch(?Expr $condition = null): void
    {
        $frame = $this->frames[count($this->frames) - 1] ?? null;

        if ($frame !== null) {
            $frame->exits[] = $this->state();
            $frame->condition = $condition;
            $this->setState(clone $frame->base);
        }
    }

    private function enterCase(Stmt\Case_ $case): void
    {
        $frame = $this->frames[count($this->frames) - 1] ?? null;

        if ($frame === null || ! ($switch = $frame->node) instanceof Stmt\Switch_) {
            return;
        }

        $start = match (true) {
            $case->cond === null => clone $frame->base,
            Ast::isConst($switch->cond, 'TRUE') => $this->assuming($case->cond, true, $frame->base),
            default => $this->assuming(new Expr\BinaryOp\Equal($switch->cond, $case->cond), true, $frame->base),
        };

        // Without a break the previous case falls through into this one.
        $this->setState($frame->started ? FlowState::join([$start, $this->state()]) : $start);
        $frame->started = true;
    }

    /**
     * The try block may have stopped anywhere, so a catch sees both what was
     * there before it and what it did.
     */
    private function enterCatch(): void
    {
        $frame = $this->frames[count($this->frames) - 1] ?? null;

        if ($frame === null) {
            return;
        }

        $frame->exits[] = $this->state();

        if ($frame->thrown === null) {
            $tried = clone $this->state();
            $tried->dead = false;
            $frame->thrown = FlowState::join([$frame->base, $tried]);
        }

        $this->setState(clone $frame->thrown);
    }

    private function enterFinally(): void
    {
        $frame = $this->frames[count($this->frames) - 1] ?? null;

        if ($frame !== null) {
            $this->setState(FlowState::join([$this->state(), ...$frame->exits]));
        }
    }

    /**
     * break and continue leave the loop or switch with the current state.
     */
    private function jump(?Expr $levels): void
    {
        $remaining = $levels instanceof Scalar\Int_ ? $levels->value : 1;

        foreach (array_reverse($this->frames) as $frame) {
            if ($frame->depth === $this->current() && ($frame->node instanceof Stmt\Switch_ || $this->isLoop($frame->node)) && --$remaining === 0) {
                $frame->exits[] = clone $this->state();

                break;
            }
        }

        $this->state()->dead = true;
    }

    private function isLoop(Node $node): bool
    {
        return $node instanceof Stmt\Foreach_ || $node instanceof Stmt\For_ || $node instanceof Stmt\While_ || $node instanceof Stmt\Do_;
    }

    /**
     * return, and throw / exit / abort() / dd() as a statement of their own.
     */
    private function endsPath(Node $node): bool
    {
        return $node instanceof Stmt\Return_ || ($node instanceof Stmt\Expression
            && ($node->expr instanceof Expr\Throw_ || $node->expr instanceof Expr\Exit_ || in_array(Ast::functionName($node->expr), ['abort', 'dd'], true)));
    }

    /**
     * The state in which $condition turned out to be $truth.
     */
    private function assuming(Expr $condition, bool $truth, FlowState $state): FlowState
    {
        if ($condition instanceof Expr\BooleanNot) {
            return $this->assuming($condition->expr, ! $truth, $state);
        }

        $and = $condition instanceof Expr\BinaryOp\BooleanAnd || $condition instanceof Expr\BinaryOp\LogicalAnd;

        if ($and || $condition instanceof Expr\BinaryOp\BooleanOr || $condition instanceof Expr\BinaryOp\LogicalOr) {
            // "a && b" is true, or "a || b" false, only when both sides are.
            $both = $this->assuming($condition->right, $truth, $this->assuming($condition->left, $and, $state));

            return $and === $truth ? $both : FlowState::join([$this->assuming($condition->left, $truth, $state), $both]);
        }

        $state = clone $state;
        $safe = $this->provenSafe($condition, $truth);

        if ($safe !== null) {
            $state->clean($safe);
        }

        return $state;
    }

    /**
     * The variable that can only hold a harmless value when $condition is $truth.
     */
    private function provenSafe(Expr $condition, bool $truth): ?string
    {
        $equals = $condition instanceof Expr\BinaryOp\Identical || $condition instanceof Expr\BinaryOp\Equal;

        if ($equals || $condition instanceof Expr\BinaryOp\NotIdentical || $condition instanceof Expr\BinaryOp\NotEqual) {
            if ($equals !== $truth) {
                return null;
            }

            foreach ([[$condition->left, $condition->right], [$condition->right, $condition->left]] as [$tested, $value]) {
                // Any non-empty string == true.
                if (($name = $this->testedVariable($tested)) !== null && $this->dynamic($value) === 0 && $this->taint($value) === 0 && ! Ast::isConst($value, 'TRUE')) {
                    return $name;
                }
            }

            return null;
        }

        // if (! $x), if (empty($x)), else of if (isset($x)): nothing in it.
        if (! $truth) {
            return $condition instanceof Expr\Isset_ && count($condition->vars) === 1
                ? $this->testedVariable($condition->vars[0])
                : $this->testedVariable($condition);
        }

        $function = Ast::functionName($condition);

        return match (true) {
            $condition instanceof Expr\Empty_ => $this->testedVariable($condition->expr),
            in_array($function, self::SAFE_CHECKS, true) => $this->testedVariable(Ast::arg($condition, 0)),
            $function === 'preg_match' => $this->isAnchoredPattern(Ast::arg($condition, 0)) ? $this->testedVariable(Ast::arg($condition, 1)) : null,
            default => $this->testedVariable($this->allowListedExpression($condition)),
        };
    }

    /**
     * $x or $this->x, also as (string) $x, strtolower($x) or ($x = ...).
     */
    private function testedVariable(?Expr $node): ?string
    {
        return match (true) {
            $node === null => null,
            ($name = $this->variableName($node)) !== null => $name,
            $node instanceof Expr\Cast\String_ => $this->testedVariable($node->expr),
            $node instanceof Expr\Assign => $this->testedVariable($node->var),
            in_array(Ast::functionName($node), ['strtolower', 'strtoupper', 'mb_strtolower', 'mb_strtoupper', 'trim'], true) => $this->testedVariable(Ast::arg($node, 0)),
            default => null,
        };
    }

    /**
     * /^...$/ describes the whole value; without anchors anything can surround the match.
     */
    private function isAnchoredPattern(?Expr $pattern): bool
    {
        // Alternatives, "anything" (.*) and negated classes ([^/], \S) still let dangerous characters in.
        return $pattern instanceof Scalar\String_
            && preg_match('/\||\.[*+{]|\[\^|\\\\[SWDN]/', $pattern->value) === 0
            && preg_match('/^\W(\^|\\\\A)(.*)(\$|\\\\z)\W[a-ln-zA-Z]*$/s', $pattern->value) === 1;
    }

    /**
     * Whether the value can carry user-controlled data that is dangerous for
     * $sink. Without a sink, input that went through any sanitizer is clean.
     */
    public function isTainted(?Node $node, ?Sink $sink = null): bool
    {
        $sinks = $this->taint($node);

        return $sink === null ? $sinks === Sink::ALL : ($sinks & $sink->value) !== 0;
    }

    /**
     * The sinks for which the value carries dangerous input (0: none).
     */
    private function taint(?Node $node): int
    {
        return match (true) {
            $node === null => 0,
            $node instanceof Expr\Variable => match (true) {
                ! is_string($node->name) => 0,
                in_array($node->name, self::SUPERGLOBALS, true) => Sink::ALL,
                default => $this->state()->tainted[$node->name] ?? 0,
            },
            $node instanceof Expr\ArrayDimFetch => $this->dimFetchTaint($node),
            $node instanceof Expr\PropertyFetch, $node instanceof Expr\NullsafePropertyFetch => $this->isRequest($node->var)
                ? Sink::ALL
                : $this->state()->tainted[(string) $this->variableName($node)] ?? $this->taint($node->var),
            $node instanceof Expr\FuncCall => $this->funcCallTaint($node),
            $node instanceof Expr\MethodCall, $node instanceof Expr\NullsafeMethodCall => $this->methodCallTaint($node),
            $node instanceof Expr\StaticCall => $this->staticCallTaint($node),
            $node instanceof Expr\Cast\Int_, $node instanceof Expr\Cast\Double, $node instanceof Expr\Cast\Bool_ => 0,
            $node instanceof Expr\Cast => $this->taint($node->expr),
            $node instanceof Expr\BinaryOp\Concat, $node instanceof Expr\BinaryOp\Coalesce => $this->taint($node->left) | $this->taint($node->right),
            $node instanceof Expr\BinaryOp => 0,
            $node instanceof Expr\Ternary => ($this->isAllowListed($node) ? 0 : $this->taint($node->if ?? $node->cond)) | $this->taint($node->else),
            $node instanceof Expr\Match_ => $this->anyTaint(array_map(fn (Node\MatchArm $arm) => $arm->body, $node->arms)),
            $node instanceof Scalar\InterpolatedString => $this->anyTaint($node->parts),
            $node instanceof Expr\Array_ => $this->anyTaint(array_map(fn (?Node\ArrayItem $item) => $item?->value, $node->items)),
            $node instanceof Expr\Assign => $this->taint($node->expr),
            $node instanceof Expr\ErrorSuppress => $this->taint($node->expr),
            default => 0,
        };
    }

    /**
     * Whether the value is every submitted field: $request->all(),
     * ->except('x'), ->input() without a key, or a variable holding that.
     */
    public function isUnfilteredInput(?Node $node): bool
    {
        if (($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) && $this->isRequest($node->var)) {
            $method = Ast::methodName($node);

            return in_array($method, self::UNFILTERED, true) && (! in_array($method, ['input', 'post', 'json'], true) || $node->args === []);
        }

        if ($node instanceof Expr\StaticCall && Ast::className($node) === 'Request') {
            return in_array(Ast::methodName($node), ['all', 'except'], true);
        }

        $name = $this->variableName($node);

        return $name !== null && (in_array($name, ['_POST', '_REQUEST', '_GET'], true) || isset($this->state()->unfiltered[$name]));
    }

    /**
     * Whether the value went through Laravel validation ($request->validated(),
     * $request->validate([...]), ->safe()). Validated input is still input, but
     * rules like "in:a,b" make it safe for identifier sinks such as orderBy().
     */
    public function isValidated(?Node $node): bool
    {
        return match (true) {
            ($name = $this->variableName($node)) !== null => isset($this->state()->validated[$name]),
            $node instanceof Expr\ArrayDimFetch => $this->isValidated($node->var),
            $node instanceof Expr\BinaryOp\Coalesce => $this->isValidated($node->left) && ! $this->isTainted($node->right),
            $node instanceof Expr\Cast => $this->isValidated($node->expr),
            $node instanceof Expr\MethodCall, $node instanceof Expr\NullsafeMethodCall, $node instanceof Expr\StaticCall => Ast::chainHasMethod($node, ['validated', 'validate', 'safe', 'validatewithbag']),
            default => false,
        };
    }

    /**
     * Whether the value is only known at runtime, i.e. not a literal, a
     * constant or a variable that only ever held literals. Casting to a
     * number makes a value static enough for injection purposes, and so does
     * a sanitizer for $sink (any sanitizer, without a sink).
     */
    public function isDynamic(?Node $node, ?Sink $sink = null): bool
    {
        $sinks = $this->dynamic($node);

        return $sink === null ? $sinks === Sink::ALL : ($sinks & $sink->value) !== 0;
    }

    /**
     * The sinks for which the value is an unknown runtime value (0: none).
     */
    private function dynamic(?Node $node): int
    {
        return match (true) {
            $node === null => 0,
            $node instanceof Scalar\String_, $node instanceof Scalar\Int_, $node instanceof Scalar\Float_,
            $node instanceof Scalar\MagicConst, $node instanceof Node\InterpolatedStringPart => 0,
            $node instanceof Expr\ConstFetch, $node instanceof Expr\ClassConstFetch => 0,
            $node instanceof Expr\Cast\Int_, $node instanceof Expr\Cast\Double, $node instanceof Expr\Cast\Bool_ => 0,
            ($name = $this->variableName($node)) !== null => $this->state()->dynamic[$name] ?? Sink::ALL,
            $node instanceof Expr\BinaryOp\Concat, $node instanceof Expr\BinaryOp\Coalesce => $this->dynamic($node->left) | $this->dynamic($node->right),
            $node instanceof Expr\Ternary => $this->dynamic($node->if ?? $node->cond) | $this->dynamic($node->else),
            $node instanceof Scalar\InterpolatedString => array_reduce($node->parts, fn (int $sinks, Node $part) => $sinks | $this->dynamic($part), 0),
            $node instanceof Expr\FuncCall => $this->unprotectedSinks($node),
            default => Sink::ALL,
        };
    }

    /**
     * The sinks a function's return value can still be dangerous for,
     * whatever goes in: 0 for a full sanitizer, all for an unknown function.
     */
    private function unprotectedSinks(Expr\FuncCall $node): int
    {
        $name = Ast::functionName($node);

        if (in_array($name, self::SANITIZERS, true)) {
            return 0;
        }

        $protected = self::PARTIAL_SANITIZERS[$name] ?? [];

        if ($name === 'filter_var') {
            $filter = Ast::arg($node, 1, 'filter');
            $filter = $filter instanceof Expr\ConstFetch ? strtoupper($filter->name->getLast()) : ($filter === null ? 'FILTER_DEFAULT' : '');

            if (! isset(self::PARTIAL_FILTERS[$filter])) {
                return 0;
            }

            $protected = self::PARTIAL_FILTERS[$filter];
        }

        return array_reduce($protected, fn (int $sinks, Sink $sink) => $sinks & ~$sink->value, Sink::ALL);
    }

    /**
     * Whether the expression is a Laravel request object.
     */
    public function isRequest(?Node $node): bool
    {
        return match (true) {
            ($name = $this->variableName($node)) !== null && isset($this->state()->requests[$name]) => true,
            $node instanceof Expr\FuncCall => Ast::functionName($node) === 'request' && $node->args === [],
            $node instanceof Expr\PropertyFetch => $node->name instanceof Node\Identifier && $node->name->toString() === 'request',
            $node instanceof Expr\StaticCall => Ast::className($node) === 'Request' && Ast::methodName($node) === 'instance',
            // Yii::$app->getRequest(), Symfony $requestStack->getCurrentRequest() / getMainRequest()
            $node instanceof Expr\MethodCall => in_array(Ast::methodName($node), ['getrequest', 'getcurrentrequest', 'getmainrequest'], true),
            default => false,
        };
    }

    /**
     * in_array($x, ['a', 'b']) ? $x : 'a' and array_key_exists($x, $map) ? $x : ...
     * only let allow-listed values through.
     */
    private function isAllowListed(Expr\Ternary $node): bool
    {
        $tested = $this->allowListedExpression($node->cond);

        return $tested !== null && $node->if !== null
            && $this->printer()->prettyPrintExpr($tested) === $this->printer()->prettyPrintExpr($this->withoutCasts($node->if));
    }

    /**
     * The value checked by in_array($value, [...]) / array_key_exists($value, $map).
     */
    private function allowListedExpression(Expr $condition): ?Expr
    {
        if (! in_array(Ast::functionName($condition), ['in_array', 'array_key_exists'], true)) {
            return null;
        }

        $tested = Ast::arg($condition, 0);
        $list = Ast::arg($condition, 1);

        return $tested !== null && ($list instanceof Expr\Array_ || $this->taint($list) === 0) ? $this->withoutCasts($tested) : null;
    }

    private function withoutCasts(Expr $node): Expr
    {
        while ($node instanceof Expr\Cast\String_) {
            $node = $node->expr;
        }

        return $node;
    }

    private function printer(): Standard
    {
        return $this->printer ??= new Standard;
    }

    private function dimFetchTaint(Expr\ArrayDimFetch $node): int
    {
        // Only the request-derived parts of $_SERVER come from the client.
        if ($node->var instanceof Expr\Variable && $node->var->name === '_SERVER') {
            return ! $node->dim instanceof Scalar\String_
                || preg_match('/^(HTTP_|REQUEST_URI|QUERY_STRING|PATH_INFO|PHP_SELF|ORIG_PATH_INFO|CONTENT_TYPE|argv)/', $node->dim->value) === 1
                ? Sink::ALL : 0;
        }

        return $this->isRequest($node->var) ? Sink::ALL : $this->taint($node->var);
    }

    private function funcCallTaint(Expr\FuncCall $node): int
    {
        $name = Ast::functionName($node);

        if ($name === null || $node->isFirstClassCallable()) {
            return 0;
        }

        if ($name === 'request') {
            return $node->getArgs() !== [] ? Sink::ALL : 0;
        }

        if ($name === 'old' || $name === 'file_get_contents' && $this->isPhpInput(Ast::arg($node, 0))) {
            return Sink::ALL;
        }

        return $this->unprotectedSinks($node) & $this->argumentTaint($node);
    }

    private function methodCallTaint(Expr\MethodCall|Expr\NullsafeMethodCall $node): int
    {
        $method = Ast::methodName($node);

        if (in_array($method, self::UNIVERSAL_SOURCE_METHODS, true)) {
            return Sink::ALL;
        }

        if (in_array($method, self::SANITIZING_METHODS, true)) {
            return 0;
        }

        if ($this->isRequest($node->var)) {
            return in_array($method, self::SOURCE_METHODS, true) ? Sink::ALL : 0;
        }

        if (in_array($method, self::SAFE_FILE_METHODS, true)) {
            return 0;
        }

        // $this->all() and $this->validate() return what the browser put in the properties.
        if ($node->var instanceof Expr\Variable && $node->var->name === 'this') {
            return in_array($method, self::PROPERTY_METHODS, true) && ($this->livewire()->input ?? []) !== [] ? Sink::ALL : 0;
        }

        // Fluent chains on tainted values (Stringable, Collection...) stay tainted.
        return $this->taint($node->var);
    }

    private function staticCallTaint(Expr\StaticCall $node): int
    {
        $class = Ast::className($node);
        $method = Ast::methodName($node);

        if ($class === 'Request' || $class === 'Input') {
            return in_array($method, self::SOURCE_METHODS, true) ? Sink::ALL : 0;
        }

        if (in_array($class, ['Str', 'Arr', 'Collection', 'Stringable'], true) && ! in_array($method, self::SANITIZING_METHODS, true)) {
            return $this->argumentTaint($node);
        }

        return 0;
    }

    private function argumentTaint(Expr\FuncCall|Expr\StaticCall $node): int
    {
        // Str::lower(...) is a closure, not a call.
        return $node->isFirstClassCallable() ? 0 : $this->anyTaint(array_map(fn (Node\Arg $arg) => $arg->value, $node->getArgs()));
    }

    private function assign(Expr $target, Expr $value, bool $append): void
    {
        $sinks = $this->taint($value);

        if ($target instanceof Expr\List_ || $target instanceof Expr\Array_) {
            $this->markTargets($target, $sinks);

            return;
        }

        $name = $this->rootVariable($target);

        if ($name === null) {
            return;
        }

        $dynamic = $this->dynamic($value);
        $request = $this->isRequest($value);
        $validated = $this->isValidated($value);
        $unfiltered = $this->isUnfilteredInput($value);
        $state = $this->state();

        // $x .= $value and $x['key'] = $value add to what $x already holds.
        if ($append || $this->variableName($target) === null) {
            $sinks |= $state->tainted[$name] ?? 0;
            $state->dynamic[$name] = $dynamic | ($state->dynamic[$name] ?? Sink::ALL);
        } else {
            $state->dynamic[$name] = $dynamic;
            unset($state->validated[$name], $state->requests[$name], $state->unfiltered[$name]);

            if ($validated) {
                $state->validated[$name] = true;
            }

            if ($request) {
                $state->requests[$name] = true;
            }

            if ($unfiltered) {
                $state->unfiltered[$name] = true;
            }
        }

        if ($sinks !== 0) {
            $state->tainted[$name] = $sinks;
        } else {
            unset($state->tainted[$name]);
        }
    }

    private function markTargets(Node $target, int $sinks): void
    {
        if ($target instanceof Expr\List_ || $target instanceof Expr\Array_) {
            foreach ($target->items as $item) {
                if ($item !== null) {
                    $this->markTargets($item->value, $sinks);
                }
            }

            return;
        }

        $name = $this->rootVariable($target);

        if ($name === null) {
            return;
        }

        $state = $this->state();
        unset($state->dynamic[$name], $state->unfiltered[$name]);

        if ($sinks !== 0) {
            $state->tainted[$name] = $sinks | ($state->tainted[$name] ?? 0);
        }
    }

    private function rootVariable(Node $node): ?string
    {
        while ($node instanceof Expr\ArrayDimFetch) {
            $node = $node->var;
        }

        return $this->variableName($node);
    }

    /**
     * What a variable is tracked as: "x" for $x, "this->x" for $this->x.
     */
    private function variableName(?Node $node): ?string
    {
        if ($node instanceof Expr\Variable) {
            return is_string($node->name) ? $node->name : null;
        }

        $property = Ast::ownProperty($node);

        return $property === null ? null : 'this->'.$property;
    }

    private function isRequestType(?Node $type): bool
    {
        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        }

        if ($type instanceof Node\UnionType || $type instanceof Node\IntersectionType) {
            return array_any($type->types, fn (Node $inner) => $this->isRequestType($inner));
        }

        return $type instanceof Name && str_ends_with($type->getLast(), 'Request')
            && ! str_contains(strtolower($type->toString()), 'psr');
    }

    private function isPhpInput(?Node $node): bool
    {
        return $node instanceof Scalar\String_ && $node->value === 'php://input';
    }

    /**
     * @param  array<int, Node|null>  $nodes
     */
    private function anyTaint(array $nodes): int
    {
        return array_reduce($nodes, fn (int $sinks, ?Node $node) => $sinks | $this->taint($node), 0);
    }

    private function state(): FlowState
    {
        return $this->scopes[$this->current()];
    }

    private function setState(FlowState $state): void
    {
        array_pop($this->scopes);
        $this->scopes[] = $state;
    }

    private function current(): int
    {
        return count($this->scopes) - 1;
    }
}
