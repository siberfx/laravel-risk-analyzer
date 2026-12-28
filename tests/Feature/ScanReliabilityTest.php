<?php

use Composer\InstalledVersions;
use Illuminate\Support\Facades\Http;
use PhpParser\Node;
use Siberfx\RiskAnalyzer\Baseline;
use Siberfx\RiskAnalyzer\Category;
use Siberfx\RiskAnalyzer\Code\FileScope;
use Siberfx\RiskAnalyzer\Finding;
use Siberfx\RiskAnalyzer\Report;
use Siberfx\RiskAnalyzer\Reporters\SarifReporter;
use Siberfx\RiskAnalyzer\RiskAnalyzer;
use Siberfx\RiskAnalyzer\Rules\AbstractProjectRule;
use Siberfx\RiskAnalyzer\Rules\Code\AbstractCodeRule;
use Siberfx\RiskAnalyzer\Rules\Dependencies\AbandonedPackages;
use Siberfx\RiskAnalyzer\ScanContext;
use Siberfx\RiskAnalyzer\Severity;

function scanCode(string $root, string|false $baseline = false): Report
{
    return app(RiskAnalyzer::class)->scan(only: ['code'], baseline: $baseline, basePath: $root);
}

it('reports a new copy of a baselined line', function () {
    $line = "    DB::select('select * from t where a = '.\$request->input('q'));\n";
    $root = $this->project(['app/A.php' => "<?php\nfunction a(\$request) {\n{$line}}\n"]);
    $path = $root.'/risk-analyzer-baseline.json';
    Baseline::fromFindings(scanCode($root)->findings)->save($path);

    expect(scanCode($root, $path)->active())->toBeEmpty();

    file_put_contents($root.'/app/A.php', "function b(\$request) {\n{$line}}\n", FILE_APPEND);
    $report = scanCode($root, $path);

    expect($report->baselined())->toHaveCount(1)
        ->and($report->active()->map(fn (Finding $finding) => $finding->line)->all())->toBe([6]);
});

it('baselines every copy that existed when it was written', function () {
    $line = "    DB::select('select * from t where a = '.\$request->input('q'));\n";
    $root = $this->project(['app/A.php' => "<?php\nfunction a(\$request) {\n{$line}{$line}}\n"]);
    $baseline = Baseline::fromFindings(scanCode($root)->findings);
    $baseline->save($root.'/b.json');

    expect($baseline->count())->toBe(2)
        ->and(scanCode($root, $root.'/b.json')->active())->toBeEmpty();
});

it('keeps accepting every copy for baselines written before 2.11', function () {
    $line = "    DB::select('select * from t where a = '.\$request->input('q'));\n";
    $root = $this->project(['app/A.php' => "<?php\nfunction a(\$request) {\n{$line}{$line}}\n"]);
    $fingerprint = scanCode($root)->findings[0]->fingerprint();
    file_put_contents($root.'/b.json', json_encode(['findings' => [['fingerprint' => $fingerprint, 'rule' => 'sql-injection', 'file' => 'app/A.php', 'message' => '']]]));

    expect(scanCode($root, $root.'/b.json')->active())->toBeEmpty();
});

it('fails the scan when a file cannot be parsed', function () {
    $report = scanCode($this->project(['app/Broken.php' => '<?php function (']));

    expect($report->findings[0]->rule)->toBe('parse-error')
        ->and($report->passes('high'))->toBeFalse();
});

it('fails the scan when a rule crashes', function () {
    app()->bind(AbandonedPackages::class, fn () => new class extends AbstractProjectRule
    {
        public function id(): string
        {
            return 'crashing-rule';
        }

        public function title(): string
        {
            return 'Crashes';
        }

        public function description(): string
        {
            return 'Always throws.';
        }

        public function category(): Category
        {
            return Category::Dependencies;
        }

        public function severity(): Severity
        {
            return Severity::Low;
        }

        public function run(ScanContext $context): iterable
        {
            throw new RuntimeException('boom');
        }
    });

    $report = app(RiskAnalyzer::class)->scan(only: ['crashing-rule'], baseline: false, basePath: $this->project([]));

    expect($report->findings[0]->rule)->toBe('scanner-error')
        ->and($report->findings[0]->message)->toContain('boom')
        ->and($report->passes('high'))->toBeFalse();
});

it('lets config lower the severity of parse errors', function () {
    config()->set('risk-analyzer.rules.severity', ['parse-error' => 'info']);
    app()->forgetInstance(RiskAnalyzer::class);

    expect(scanCode($this->project(['app/Broken.php' => '<?php function (']))->passes('high'))->toBeTrue();
});

it('still reports an advisory whose details cannot be loaded', function () {
    Http::fake([
        'api.osv.dev/v1/querybatch' => Http::response(['results' => [['vulns' => [['id' => 'GHSA-aaaa-bbbb-cccc'], ['id' => 'GHSA-dddd-eeee-ffff']]]]]),
        'api.osv.dev/v1/vulns/GHSA-aaaa-bbbb-cccc' => Http::response('down', 503),
        'api.osv.dev/v1/vulns/GHSA-dddd-eeee-ffff' => Http::response(['id' => 'GHSA-dddd-eeee-ffff', 'summary' => 'Known', 'database_specific' => ['severity' => 'HIGH']]),
    ]);
    $root = $this->project(['composer.lock' => json_encode(['packages' => [['name' => 'acme/http', 'version' => '1.0.0']], 'packages-dev' => []])]);

    $findings = app(RiskAnalyzer::class)->scan(only: ['vulnerable-dependency'], baseline: false, basePath: $root)->findings;

    expect($findings)->toHaveCount(2)
        ->and($findings[0]->message)->toContain('Known')
        ->and($findings[1]->message)->toContain('acme/http 1.0.0', 'GHSA-aaaa-bbbb-cccc', 'could not be loaded')
        ->and($findings[1]->severity)->toBe(Severity::Medium)
        ->and($findings[1]->remediation)->not->toContain('No fixed version')
        ->and($findings[1]->remediation)->toContain('https://github.com/advisories/GHSA-aaaa-bbbb-cccc');
});

it('puts the installed package version in SARIF reports', function () {
    $driver = json_decode((new SarifReporter)->render(new Report([], [], 0.0, false)), true)['runs'][0]['tool']['driver'];

    expect($driver['version'])->toBe(InstalledVersions::getPrettyVersion('siberfx/laravel-risk-analyzer'))
        ->and(SarifReporter::versionInfo('v2.11.0'))->toBe(['version' => '2.11.0', 'semanticVersion' => '2.11.0'])
        ->and(SarifReporter::versionInfo('dev-main'))->toBe(['version' => 'dev-main'])
        ->and(SarifReporter::versionInfo(null))->toBe([]);
});

it('states the real number of rules in the README', function () {
    preg_match_all('/\b(\d+) rules\b/', (string) file_get_contents(__DIR__.'/../../README.md'), $matches);

    expect(array_unique($matches[1]))->toBe([(string) count(RiskAnalyzer::BUILT_IN)]);
});

it('analyses files that use first-class callables on Str and Arr', function () {
    $report = scanCode($this->project(['app/A.php' => controllerAction('$names = array_map(Str::lower(...), $names); $x = Str::of(...); DB::select("select ".$request->input("q"));')]));

    expect($report->active()->map(fn (Finding $finding) => $finding->rule)->all())->toBe(['sql-injection']);
});

it('keeps the findings of other files when one file crashes a rule', function () {
    app(RiskAnalyzer::class)->extend(new class extends AbstractCodeRule
    {
        public function id(): string
        {
            return 'crashing-code-rule';
        }

        public function title(): string
        {
            return 'Crashes';
        }

        public function description(): string
        {
            return 'Throws on goto.';
        }

        public function severity(): Severity
        {
            return Severity::Low;
        }

        public function inspect(Node $node, FileScope $file): iterable
        {
            if ($node instanceof Node\Stmt\Goto_) {
                throw new RuntimeException('boom');
            }

            return [];
        }
    });

    $report = scanCode($this->project([
        'app/A.php' => "<?php\na:\ngoto a;\n",
        'app/B.php' => controllerAction('DB::select("select ".$request->input("q"));'),
    ]));
    $error = $report->active()->firstWhere('rule', 'scanner-error');

    expect($report->active()->pluck('rule')->all())->toContain('sql-injection')
        ->and($error->file)->toBe('app/A.php')
        ->and($error->message)->toContain('boom')
        ->and($error->severity)->toBe(Severity::High);
});
