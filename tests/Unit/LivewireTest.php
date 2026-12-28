<?php

use Siberfx\RiskAnalyzer\RiskAnalyzer;

/**
 * A Livewire component with the given class body.
 */
function livewire(string $body, string $extends = 'Component'): string
{
    return "<?php\nnamespace App\\Livewire;\n\nuse App\\Models\\Post;\nuse Illuminate\\Support\\Facades\\DB;\nuse Livewire\\Attributes\\Locked;\nuse Livewire\\Attributes\\On;\nuse Livewire\\Attributes\\Url;\nuse Livewire\\Component;\nuse Livewire\\Form;\n\nclass Demo extends {$extends}\n{\n{$body}\n}\n";
}

/**
 * @return list<string> the severities reported
 */
function severities(string $rule, string $code, string $path = 'app/Livewire/Demo.php'): array
{
    return array_map(fn ($finding) => $finding->severity->value, findingsFor($rule, $code, $path));
}

it('treats public component properties as input', function (string $body, ?string $severity) {
    expect(severities('sql-injection', livewire($body)))->toBe($severity === null ? [] : [$severity]);
})->with([
    'string' => ['public string $q = ""; function render() { DB::select("select {$this->q}"); }', 'critical'],
    'untyped' => ['public $q; function render() { DB::select("select {$this->q}"); }', 'critical'],
    'nullable string' => ['public ?string $q = null; function render() { DB::select("select {$this->q}"); }', 'critical'],
    'array item' => ['public array $filters = []; function render() { DB::select("select {$this->filters["q"]}"); }', 'critical'],
    'through a variable' => ['public $q; function render() { $x = trim($this->q); DB::select("select $x"); }', 'critical'],
    'in a private method' => ['public $q; private function rows() { return DB::select("select {$this->q}"); }', 'critical'],
    'in a closure' => ['public $q; function render() { return tap(1, function () { DB::select("select {$this->q}"); }); }', 'critical'],
    'form object' => ['public PostForm $form; function render() { DB::select("select {$this->form->title}"); }', 'critical'],
    'all()' => ['public $q; function render() { $data = $this->all(); DB::select("select {$data["q"]}"); }', 'critical'],
    'validate()' => ['public $q; function save() { $data = $this->validate(); DB::select("select {$data["q"]}"); }', 'critical'],
    'locked' => ['#[Locked] public $q; function render() { DB::select("select {$this->q}"); }', 'medium'],
    'locked but from the query string' => ['#[Locked, Url] public $q; function render() { DB::select("select {$this->q}"); }', 'critical'],
    'protected' => ['protected $q; function render() { DB::select("select {$this->q}"); }', 'medium'],
    'protected set' => ['public protected(set) string $q = ""; function render() { DB::select("select {$this->q}"); }', 'medium'],
    'int' => ['public int $id = 0; function render() { DB::select("select {$this->id}"); }', null],
    'model' => ['public Post $post; function render() { DB::select("select {$this->post->title}"); }', 'medium'],
    'untyped, holding a bound model' => ['public $post; function mount(Post $post) { $this->post = $post; } function render() { DB::select("select {$this->post->title}"); }', 'medium'],
    'untyped, holding a queried model' => ['public $post; function mount($id) { $this->post = Post::with("tags")->findOrFail($id); } function render() { DB::select("select {$this->post->title}"); }', 'medium'],
    'mount runs before the browser can set it' => ['public $q; function mount() { DB::select("select {$this->q}"); }', 'medium'],
    'query string property in mount' => ['#[Url] public $q; function mount() { DB::select("select {$this->q}"); }', 'critical'],
]);

it('treats action parameters as input', function (string $body, ?string $severity) {
    expect(severities('sql-injection', livewire($body)))->toBe($severity === null ? [] : [$severity]);
})->with([
    'untyped' => ['public function sort($by) { DB::select("select $by"); }', 'critical'],
    'string' => ['public function sort(string $by) { DB::select("select $by"); }', 'critical'],
    'event listener' => ['#[On("sorted")] public function sorted(string $by) { DB::select("select $by"); }', 'critical'],
    'updated hook' => ['public $q; public function updatedQ($value) { DB::select("select $value"); }', 'critical'],
    'int' => ['public function show(int $id) { DB::select("select $id"); }', 'medium'],
    'protected method' => ['protected function sort($by) { DB::select("select $by"); }', 'medium'],
    'mount' => ['public function mount($by) { DB::select("select $by"); }', 'medium'],
    'static method' => ['public static function sort($by) { DB::select("select $by"); }', 'medium'],
]);

it('follows checks and assignments on properties', function (string $rule, string $body, ?string $severity) {
    expect(severities($rule, livewire($body)))->toBe($severity === null ? [] : [$severity]);
})->with([
    'allow-list default' => ['sql-injection', 'public $s; function render() { if (! in_array($this->s, ["id", "name"])) { $this->s = "id"; } DB::select("select {$this->s}"); }', null],
    'allow-list return' => ['sql-injection', 'public $s; function render() { if (! in_array($this->s, ["id"])) { return; } Post::orderBy($this->s)->get(); }', null],
    'allow-list ternary' => ['sql-injection', 'public $s; function render() { $s = in_array($this->s, ["id"]) ? $this->s : "id"; Post::orderBy($s)->get(); }', null],
    'default when empty' => ['sql-injection', 'public $s; function render() { if (! $this->s) { $this->s = "id"; } DB::select("select {$this->s}"); }', 'critical'],
    'overwritten' => ['sql-injection', 'public $s; function render() { $this->s = "id"; DB::select("select {$this->s}"); }', null],
    'orderBy' => ['sql-injection', 'public $s = "id"; function render() { return Post::orderBy($this->s)->get(); }', 'medium'],
    'orderBy after validate()' => ['sql-injection', 'public $s = "id"; function save() { $this->validate(); return Post::orderBy($this->s)->get(); }', null],
    'orderBy after validateOnly() of another property' => ['sql-injection', 'public $s; public $t; function save() { $this->validateOnly("t"); return Post::orderBy($this->s)->get(); }', 'medium'],
    'where value' => ['sql-injection', 'public $q; function render() { return Post::where("title", "like", "%{$this->q}%")->get(); }', null],
    'temporary upload path' => ['path-traversal', 'public $photo; function save() { return file_get_contents($this->photo->getRealPath()); }', null],
    'path' => ['path-traversal', 'public $file; function show() { return file_get_contents("docs/".$this->file); }', 'high'],
    'ssrf' => ['ssrf', 'public string $url = ""; function fetch() { return \Illuminate\Support\Facades\Http::get($this->url); }', 'high'],
]);

it('only treats Livewire classes this way', function (string $code, string $severity) {
    expect(severities('sql-injection', $code))->toBe([$severity]);
})->with([
    'form' => [livewire('public string $q = ""; function store() { DB::select("select {$this->q}"); }', 'Form'), 'critical'],
    'form method parameter' => [livewire('public function store($q) { DB::select("select $q"); }', 'Form'), 'medium'],
    'own base component' => [livewire('public string $q = ""; function render() { DB::select("select {$this->q}"); }', 'BaseTable'), 'critical'],
    'v2 namespace' => ["<?php\nnamespace App\\Http\\Livewire;\nclass A extends Table { public \$q; function render() { DB::select(\"select {\$this->q}\"); } }", 'critical'],
    'trait for components' => ["<?php\nnamespace App\\Livewire\\Concerns;\ntrait Sorts { public \$q; function rows() { DB::select(\"select {\$this->q}\"); } }", 'critical'],
    'blade component' => ["<?php\nnamespace App\\View\\Components;\nclass A extends \\Illuminate\\View\\Component { public \$q; function render() { DB::select(\"select {\$this->q}\"); } }", 'medium'],
    'plain class' => ["<?php\nnamespace App\\Services;\nclass A { public \$q; function run() { DB::select(\"select {\$this->q}\"); } }", 'medium'],
    'helper class next to components' => ["<?php\nnamespace App\\Livewire;\nclass A { public \$q; function run() { DB::select(\"select {\$this->q}\"); } }", 'medium'],
]);

it('follows input through a property within a method of any class', function () {
    expect(severities('sql-injection', controllerAction('$this->q = $request->input("q"); DB::select("select {$this->q}");')))->toBe(['critical'])
        ->and(severities('mass-assignment', controllerAction('$this->data = $request->all(); User::create($this->data);')))->toBe(['medium']);
});

it('scans single-file and multi-file components', function () {
    $class = "use Livewire\\Component;\nuse Illuminate\\Support\\Facades\\DB;\n\nnew class extends Component {\n    public string \$q = '';\n    public function rows() { return DB::select(\"select {\$this->q}\"); }\n};";
    $root = $this->project([
        'resources/views/components/⚡search.blade.php' => "<?php\n{$class}\n?>\n<div>{{ \$q }}</div>\n",
        'resources/views/livewire/volt.blade.php' => "\n<?php\n".str_replace('Livewire\\Component', 'Livewire\\Volt\\Component', $class)."\n?>\n<div></div>\n",
        'resources/views/components/⚡multi/multi.php' => "<?php\n{$class}\n",
        'resources/views/plain.blade.php' => "<?php\ndd(\$x);\n?>\n<div>@if (\$a < 1) {{ \$b }} @endif</div>\n",
    ]);

    $findings = app(RiskAnalyzer::class)->scan(only: ['code'], baseline: false, basePath: $root)->findings;
    $found = array_map(fn ($finding) => $finding->rule.' '.$finding->file.':'.$finding->line, $findings);
    sort($found);

    expect($found)->toBe([
        'sql-injection resources/views/components/⚡multi/multi.php:7',
        'sql-injection resources/views/components/⚡search.blade.php:7',
        'sql-injection resources/views/livewire/volt.blade.php:8',
    ]);
});
