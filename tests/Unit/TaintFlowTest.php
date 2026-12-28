<?php

use Siberfx\RiskAnalyzer\RiskAnalyzer;

/*
 * Each case: rule id, statements inside a controller action that receives
 * Request $request, and the expected severity (null = must not be reported).
 */
it('merges what each branch does to a variable', function (string $rule, string $body, ?string $severity) {
    $findings = findingsFor($rule, controllerAction($body));

    expect(array_map(fn ($finding) => $finding->severity->value, $findings))->toBe($severity === null ? [] : [$severity]);
})->with([
    'default when missing' => ['sql-injection', '$x = $request->input("q"); if ($x === null) { $x = "1"; } DB::select("select $x");', 'critical'],
    'else branch' => ['sql-injection', 'if ($request->has("q")) { $x = $request->input("q"); } else { $x = "1"; } DB::select("select $x");', 'critical'],
    'elseif branch' => ['sql-injection', 'if ($a) { $x = "a"; } elseif ($b) { $x = $request->input("q"); } else { $x = "1"; } DB::select("select $x");', 'critical'],
    'else does not see the other branch' => ['sql-injection', '$x = "1"; if ($a) { $x = $request->input("q"); } else { DB::select("select $x"); }', null],
    'every branch overwrites' => ['sql-injection', '$x = $request->input("q"); if ($a) { $x = "a"; } else { $x = "b"; } DB::select("select $x");', null],
    'branch that returns' => ['sql-injection', '$x = "1"; if ($a) { $x = $request->input("q"); return $x; } DB::select("select $x");', null],
    'conditional throw does not end the path' => ['sql-injection', '$x = $request->input("q") ?? throw new \Exception; DB::select("select $x");', 'critical'],
    'switch case' => ['sql-injection', 'switch ($a) { case 1: $x = $request->input("q"); break; default: $x = "1"; } DB::select("select $x");', 'critical'],
    'switch overwrites everywhere' => ['sql-injection', '$x = $request->input("q"); switch ($a) { case 1: $x = "a"; break; default: $x = "b"; } DB::select("select $x");', null],
    'switch fallthrough' => ['sql-injection', '$x = "1"; switch ($a) { case 1: $x = $request->input("q"); case 2: DB::select("select $x"); }', 'critical'],
    'loop that may not run' => ['sql-injection', '$x = $request->input("q"); foreach ($rows as $row) { $x = "1"; } DB::select("select $x");', 'critical'],
    'break inside a loop' => ['sql-injection', '$x = "1"; foreach ($rows as $row) { if ($row) { $x = $request->input("q"); break; } } DB::select("select $x");', 'critical'],
    'catch block default' => ['sql-injection', 'try { $x = $request->input("q"); } catch (\Exception $e) { $x = "1"; } DB::select("select $x");', 'critical'],
    'catch block returns' => ['sql-injection', '$x = $request->input("q"); try { $x = "1"; } catch (\Exception $e) { return; } DB::select("select $x");', null],
    'finally runs last' => ['sql-injection', '$x = $request->input("q"); try { foo(); } catch (\Exception $e) { bar(); } finally { $x = "1"; } DB::select("select $x");', null],
    'closure return stays in the closure' => ['sql-injection', '$x = $request->input("q"); if ($a) { $f = function () { return 1; }; } else { $x = "1"; } DB::select("select $x");', 'critical'],

    // Values checked in the condition are safe where the check holds.
    'allow-list default' => ['sql-injection', '$x = $request->input("q"); if (! in_array($x, ["id", "name"], true)) { $x = "id"; } DB::select("select $x");', null],
    'allow-list with strtolower' => ['sql-injection', '$x = $request->input("q"); if (! in_array(strtolower($x), ["asc", "desc"])) { $x = "asc"; } $q->orderByRaw("id $x");', null],
    'allow-list then abort' => ['sql-injection', '$x = $request->input("q"); if (! in_array($x, ["id"])) { abort(400); } DB::select("select $x");', null],
    'allow-list that only logs' => ['sql-injection', '$x = $request->input("q"); if (! in_array($x, ["id"])) { logger("bad"); } DB::select("select $x");', 'critical'],
    'compared with literals' => ['sql-injection', '$x = $request->input("q"); if ($x !== "asc" && $x !== "desc") { $x = "asc"; } DB::select("select $x");', null],
    'compared with input' => ['sql-injection', '$x = $request->input("q"); if ($x !== $request->input("p")) { $x = "asc"; } DB::select("select $x");', 'critical'],
    'numeric check' => ['sql-injection', '$x = $request->input("q"); if (! is_numeric($x)) { $x = 0; } DB::select("select $x");', null],
    'anchored pattern' => ['sql-injection', '$x = $request->input("q"); if (! preg_match("/^[a-z_]+$/", $x)) { $x = "id"; } DB::select("select $x");', null],
    'unanchored pattern' => ['sql-injection', '$x = $request->input("q"); if (! preg_match("/[a-z_]+/", $x)) { $x = "id"; } DB::select("select $x");', 'critical'],
    'switch on literals' => ['sql-injection', '$x = $request->input("q"); switch ($x) { case "asc": case "desc": break; default: $x = "asc"; } DB::select("select $x");', null],
    'validated with a default' => ['sql-injection', '$x = $request->validated("sort"); if (! $x) { $x = "id"; } User::orderBy($x)->get();', null],
]);

it('only trusts a sanitizer for the sink it protects', function (string $rule, string $body, ?string $severity) {
    $findings = findingsFor($rule, controllerAction($body));

    expect(array_map(fn ($finding) => $finding->severity->value, $findings))->toBe($severity === null ? [] : [$severity]);
})->with([
    'strip_tags in SQL' => ['sql-injection', '$x = strip_tags($request->input("q")); DB::select("select $x");', 'critical'],
    'htmlspecialchars in SQL' => ['sql-injection', 'DB::select("select " . htmlspecialchars($request->input("q")));', 'critical'],
    'htmlspecialchars of a runtime value in SQL' => ['sql-injection', '$x = htmlspecialchars($this->name()); DB::select("select $x");', 'medium'],
    'json_encode in SQL' => ['sql-injection', 'DB::select("select \'" . json_encode($request->input("q")) . "\'");', 'critical'],
    'md5 in SQL' => ['sql-injection', 'DB::select("select \'" . md5($request->input("q")) . "\'");', null],
    'intval of escaped input in SQL' => ['sql-injection', 'DB::select("select " . intval(strip_tags($request->input("q"))));', null],
    'strip_tags in a command' => ['command-injection', 'exec("ls " . strip_tags($request->input("q")));', 'critical'],
    'basename in a command' => ['command-injection', 'exec("ls " . basename($request->input("q")));', 'critical'],
    'escapeshellarg around basename' => ['command-injection', 'exec("ls " . escapeshellarg(basename($request->input("q"))));', null],
    'htmlspecialchars in a path' => ['path-traversal', 'readfile("docs/" . htmlspecialchars($request->input("q")));', 'high'],
    'basename in an include' => ['code-execution', 'include "pages/" . basename($request->input("q"));', null],
    'escaped redirect target' => ['open-redirect', 'return redirect(e($request->input("next")));', 'high'],
    'filter_var without a filter' => ['sql-injection', 'DB::select("select " . filter_var($request->input("q")));', 'critical'],
    'filter_var with an int filter' => ['sql-injection', 'DB::select("select " . filter_var($request->input("q"), FILTER_VALIDATE_INT));', null],
    'filter_var url for SSRF' => ['ssrf', 'Http::get(filter_var($request->input("q"), FILTER_VALIDATE_URL));', 'high'],
    'json_encode in a page' => ['xss-echo', 'echo json_encode($request->all());', null],
    'strip_tags in a page' => ['xss-echo', 'echo strip_tags($request->input("q"));', null],
    'basename in a page' => ['xss-echo', 'echo basename($request->input("q"));', 'high'],
]);

it('follows unfiltered input into a variable before a mass assignment', function (string $body, ?string $severity) {
    $findings = findingsFor('mass-assignment', controllerAction($body));

    expect(array_map(fn ($finding) => $finding->severity->value, $findings))->toBe($severity === null ? [] : [$severity]);
})->with([
    'variable' => ['$data = $request->all(); User::create($data);', 'medium'],
    'variable with an extra key' => ['$data = $request->all(); $data["team_id"] = 1; $user->update($data);', 'medium'],
    'forced write' => ['$data = request()->all(); $user->forceFill($data);', 'high'],
    'set in one branch' => ['$data = []; if ($a) { $data = $request->all(); } User::create($data);', 'medium'],
    'copied variable' => ['$all = $request->all(); $data = $all; User::create($data);', 'medium'],
    'replaced by validated data' => ['$data = $request->all(); $data = $request->validated(); User::create($data);', null],
    'one field of it' => ['$data = $request->all(); User::create(["name" => $data["name"]]);', null],
]);

it('finds provider tokens inside longer strings', function (string $literal, bool $reported) {
    expect(findingsFor('hardcoded-secret', "<?php\n\$x = '{$literal}';"))->toHaveCount($reported ? 1 : 0);
})->with([
    'bearer header' => ['Bearer ghp_'.'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5', true],
    'clone url' => ['https://ghp_'.'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5@github.com/acme/app.git', true],
    'long css class' => ['btn sk-loading-placeholder-container-wrapper', false],
    'plain text' => ['Bearer token required', false],
]);

it('honours secrets.allow for a token inside a longer string', function () {
    config()->set('risk-analyzer.secrets.allow', ['ghp_'.'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5']);
    app()->forgetInstance(RiskAnalyzer::class);

    expect(findingsFor('hardcoded-secret', "<?php\n\$x = 'Bearer ghp_"."aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5';"))->toBeEmpty();
});

it('does not trust a pattern that lets anything through', function (string $pattern) {
    $findings = findingsFor('sql-injection', controllerAction('$x = $request->input("q"); if (! preg_match(\''.$pattern.'\', $x)) { return; } DB::select("select $x");'));

    expect($findings)->toHaveCount(1);
})->with(['/^.+$/', '/^[^;]+$/', '/^\S+$/', '/^a$|b/']);
