<?php

namespace Siberfx\RiskAnalyzer\Code;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Name;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;

/**
 * What a visitor controls in a Livewire component, form object or a trait for
 * them: the browser can set public properties and call public methods with any
 * arguments, whatever the page itself does.
 */
final class LivewireClass
{
    private const array COMPONENTS = ['Livewire\Component', 'Livewire\Volt\Component', 'LivewireUI\Modal\ModalComponent'];

    private const string FORM = 'Livewire\Form';

    /** Public methods Livewire calls itself and the browser cannot. */
    private const string LIFECYCLE = '/^(__.*|(boot|booted|initialize|mount|hydrate|dehydrate)([A-Z_].*)?|render|rendering|rendered|placeholder|exception|with)$/';

    /** Calls that return a model or another object, not something the browser sent. */
    private const array OBJECT_METHODS = ['find', 'findorfail', 'findornew', 'first', 'firstorfail', 'firstornew', 'firstorcreate', 'sole', 'create', 'make', 'user'];

    /** @var list<string> properties the browser can set */
    public private(set) array $input = [];

    /** @var list<string> properties already set from the query string when mount() runs */
    public private(set) array $url = [];

    /** @var list<string> properties whose type only holds harmless values */
    public private(set) array $safe = [];

    private function __construct(Stmt\ClassLike $class, private readonly bool $callable)
    {
        $objects = $this->objectProperties($class);

        foreach ($class->getProperties() as $property) {
            if (! $property->isPublic() || $property->isStatic() || $property->isReadonly() || $property->isPrivateSet() || $property->isProtectedSet()) {
                continue;
            }

            $url = $this->hasAttribute($property, 'Url');

            // Locked rejects updates, but #[Url] still fills the property from the query string.
            $locked = $this->hasAttribute($property, 'Locked') && ! $url;

            foreach ($property->props as $item) {
                $name = $item->name->toString();

                if ($this->isScalarNumber($property->type)) {
                    $this->safe[] = $name;
                } elseif (! $locked && $this->carriesInput($property->type, isProperty: true) && ! ($property->type === null && in_array($name, $objects, true))) {
                    $this->input[] = $name;

                    if ($url) {
                        $this->url[] = $name;
                    }
                }
            }
        }
    }

    /**
     * Expects resolved names (NameResolver). Null when $class is not Livewire's.
     */
    public static function from(Stmt\ClassLike $class): ?self
    {
        // App\Livewire and App\Http\Livewire hold components, also those extending a base class of the app.
        $inNamespace = preg_match('/\\\\Livewire\\\\/', (string) $class->namespacedName?->toString()) === 1;

        if ($class instanceof Stmt\Trait_) {
            return $inNamespace ? new self($class, callable: true) : null;
        }

        if (! $class instanceof Stmt\Class_ || $class->extends === null) {
            return null;
        }

        $parent = $class->extends->toString();

        return match (true) {
            $parent === self::FORM => new self($class, callable: false),
            in_array($parent, self::COMPONENTS, true) => new self($class, callable: true),
            $inNamespace && ! str_starts_with($parent, 'Livewire\\') => new self($class, callable: ! str_ends_with($parent, 'Form')),
            default => null,
        };
    }

    public function isMount(Stmt\ClassMethod $method): bool
    {
        return preg_match('/^mount([A-Z_].*)?$/', $method->name->toString()) === 1;
    }

    /**
     * Parameters whose value the browser chooses: those of actions, event
     * listeners and updating/updated hooks.
     *
     * @return list<string>
     */
    public function inputParameters(Stmt\ClassMethod $method): array
    {
        $name = $method->name->toString();

        if (! $method->isPublic() || $method->isStatic() || preg_match(self::LIFECYCLE, $name) === 1
            || (! $this->callable && preg_match('/^(updating|updated)/', $name) !== 1)) {
            return [];
        }

        $parameters = [];

        foreach ($method->params as $param) {
            if ($param->var instanceof Expr\Variable && is_string($param->var->name) && $this->carriesInput($param->type)) {
                $parameters[] = $param->var->name;
            }
        }

        return $parameters;
    }

    /**
     * Whether a value of this type can hold any text the browser sends. Class
     * types are models, enums and services, except the few Livewire fills in.
     */
    private function carriesInput(?Node $type, bool $isProperty = false): bool
    {
        return match (true) {
            $type === null => true,
            $type instanceof Node\NullableType => $this->carriesInput($type->type, $isProperty),
            $type instanceof Node\UnionType => array_any($type->types, fn (Node $inner) => $this->carriesInput($inner, $isProperty)),
            $type instanceof Node\Identifier => in_array($type->toLowerString(), ['string', 'array', 'mixed', 'iterable', 'object'], true),
            $type instanceof Name => $isProperty && (str_ends_with($type->getLast(), 'Form')
                || in_array($type->toString(), ['Illuminate\Support\Collection', 'Illuminate\Support\Stringable'], true)),
            default => false,
        };
    }

    private function isScalarNumber(?Node $type): bool
    {
        return match (true) {
            $type instanceof Node\NullableType => $this->isScalarNumber($type->type),
            $type instanceof Node\Identifier => in_array($type->toLowerString(), ['int', 'float', 'bool'], true),
            default => false,
        };
    }

    private function hasAttribute(Stmt\Property $property, string $name): bool
    {
        return array_any($property->attrGroups, fn (Node\AttributeGroup $group) => array_any($group->attrs, fn (Node\Attribute $attribute) => $attribute->name->getLast() === $name));
    }

    /**
     * Untyped properties that are given an object, such as a bound model in
     * mount(). Livewire does not let the browser replace those.
     *
     * @return list<string>
     */
    private function objectProperties(Stmt\ClassLike $class): array
    {
        $names = [];

        foreach ($class->getMethods() as $method) {
            $objects = [];

            foreach ($method->params as $param) {
                if ($param->type instanceof Name && $param->var instanceof Expr\Variable && is_string($param->var->name)) {
                    $objects[] = $param->var->name;
                }
            }

            foreach ((new NodeFinder)->findInstanceOf($method->stmts ?? [], Expr\Assign::class) as $assign) {
                $name = Ast::ownProperty($assign->var);

                if ($name !== null && ($assign->expr instanceof Expr\New_
                    || ($assign->expr instanceof Expr\Variable && in_array($assign->expr->name, $objects, true))
                    || in_array(Ast::methodName($assign->expr), self::OBJECT_METHODS, true))) {
                    $names[] = $name;
                }
            }
        }

        return $names;
    }
}
