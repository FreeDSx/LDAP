<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Performance\FreeDSx\Ldap\Compare;

use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use InvalidArgumentException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\ConsoleOutputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Performance\FreeDSx\Ldap\Config;
use Tests\Performance\FreeDSx\Ldap\Config\Backend;
use Tests\Performance\FreeDSx\Ldap\Config\DirectorySettings;
use Tests\Performance\FreeDSx\Ldap\Config\FeatureLevel;
use Tests\Performance\FreeDSx\Ldap\Config\OutputFormat;
use Tests\Performance\FreeDSx\Ldap\Config\RunSettings;
use Tests\Performance\FreeDSx\Ldap\Config\SearchSettings;
use Tests\Performance\FreeDSx\Ldap\Config\SeedSettings;
use Tests\Performance\FreeDSx\Ldap\Config\ServerMode;
use Tests\Performance\FreeDSx\Ldap\Config\ServerSettings;
use Tests\Performance\FreeDSx\Ldap\Driver;
use Tests\Performance\FreeDSx\Ldap\Report\Report;
use Tests\Performance\FreeDSx\Ldap\Stats\StatsSnapshot;
use Tests\Performance\FreeDSx\Ldap\Workload\Mix\WorkloadMix;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;
use Throwable;

final class BenchCompareCommand extends Command
{
    use ConsoleOptionsTrait;

    private const DEFAULT_SOURCE_LABEL = 'FreeDSx';

    private const DEFAULT_SOURCE_PORT = 10389;

    /**
     * The write mixes need an identity the harness treats as an administrator.
     */
    private const DEFAULT_SOURCE_BIND_DN = 'cn=admin,dc=foo,dc=bar';

    private const DEFAULT_SOURCE_BIND_PASSWORD = '12345';

    private const DEFAULT_SOURCE_BASE_DN = 'dc=foo,dc=bar';

    private const DEFAULT_TARGET_LABEL = 'Target';

    private const DEFAULT_TARGET_PORT = 10390;

    private const DEFAULT_TARGET_BIND_DN = 'cn=admin,dc=example,dc=com';

    private const DEFAULT_TARGET_BIND_PASSWORD = 'P@ssword12345';

    private const DEFAULT_TARGET_BASE_DN = 'dc=example,dc=com';

    protected static $defaultName = 'load-compare';

    protected static $defaultDescription = 'Benchmark a source LDAP server against a target under identical workload parameters.';

    protected function configure(): void
    {
        $this
            ->addOption(
                'clients',
                null,
                InputOption::VALUE_REQUIRED,
                'Concurrent coroutines',
                '16',
            )
            ->addOption(
                'duration',
                null,
                InputOption::VALUE_REQUIRED,
                'Seconds per run (default 15 unless --ops is set)',
            )
            ->addOption(
                'ops',
                null,
                InputOption::VALUE_REQUIRED,
                'Total ops per client (alternative to --duration)',
            )
            ->addOption(
                'warmup',
                null,
                InputOption::VALUE_REQUIRED,
                'Warmup seconds before sampling',
                '3',
            )
            ->addOption(
                'mix',
                null,
                InputOption::VALUE_REQUIRED,
                'Op mix, comma-separated weights (default: the --features level\'s mix)',
            )
            ->addOption(
                'features',
                null,
                InputOption::VALUE_REQUIRED,
                'Defaults for --tls and the mix: baseline turns none on, production connects over ldaps and adds failed '
                    . 'binds; each server\'s own audit and lockout settings are its setup\'s to make',
                FeatureLevel::Baseline->value,
            )
            ->addOption(
                'tls',
                null,
                InputOption::VALUE_REQUIRED,
                'How both sides are reached, verified against the test certificate: '
                    . self::enumChoices(TlsMode::cases()) . ' (default from --features)',
            )
            ->addOption(
                'seed-entries',
                null,
                InputOption::VALUE_REQUIRED,
                'Fixture entries to pre-seed under each side write base',
                '5000',
            )
            ->addOption(
                'seed-groups',
                null,
                InputOption::VALUE_REQUIRED,
                'Groups to seed for the group ops; each client works against its own (0 = none)',
                '0',
            )
            ->addOption(
                'seed-group-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Members seeded into each group, drawn from the seeded entries',
                '0',
            )
            ->addOption(
                'rng-seed',
                null,
                InputOption::VALUE_REQUIRED,
                'RNG seed for reproducible workloads (applied to both runs)',
            )
            ->addOption(
                'source-host',
                null,
                InputOption::VALUE_REQUIRED,
                'Source server host',
                '127.0.0.1',
            )
            ->addOption(
                'source-port',
                null,
                InputOption::VALUE_REQUIRED,
                'Source server port',
                (string) self::DEFAULT_SOURCE_PORT,
            )
            ->addOption(
                'source-bind-dn',
                null,
                InputOption::VALUE_REQUIRED,
                'DN to bind to the source for seeding + workload',
                self::DEFAULT_SOURCE_BIND_DN,
            )
            ->addOption(
                'source-bind-password',
                null,
                InputOption::VALUE_REQUIRED,
                'Password paired with --source-bind-dn',
                self::DEFAULT_SOURCE_BIND_PASSWORD,
            )
            ->addOption(
                'source-run-bind-dn',
                null,
                InputOption::VALUE_REQUIRED,
                'DN the workload binds to the source as, subject to its access control (defaults to --source-bind-dn)',
            )
            ->addOption(
                'source-run-bind-password',
                null,
                InputOption::VALUE_REQUIRED,
                'Password paired with --source-run-bind-dn',
            )
            ->addOption(
                'source-sort-ordering-rule',
                null,
                InputOption::VALUE_REQUIRED,
                'Ordering rule the source\'s sorted searches name for sn, for a schema that declares none',
            )
            ->addOption(
                'source-password-hash',
                null,
                InputOption::VALUE_REQUIRED,
                'Where the source\'s seeded passwords get their hash: ' . self::enumChoices(SeedPasswordSource::cases()),
                SeedPasswordSource::Ssha->value,
            )
            ->addOption(
                'source-base-dn',
                null,
                InputOption::VALUE_REQUIRED,
                'Source base DN below which the bench subtree is created',
                self::DEFAULT_SOURCE_BASE_DN,
            )
            ->addOption(
                'source-label',
                null,
                InputOption::VALUE_REQUIRED,
                'Display name for the source server in the report (the project under test)',
                self::DEFAULT_SOURCE_LABEL,
            )
            ->addOption(
                'target-host',
                null,
                InputOption::VALUE_REQUIRED,
                'Target server host',
                '127.0.0.1',
            )
            ->addOption(
                'target-port',
                null,
                InputOption::VALUE_REQUIRED,
                'Target server port (the bundled bench OpenLDAP publishes 10390; use 389 for a standard slapd)',
                (string) self::DEFAULT_TARGET_PORT,
            )
            ->addOption(
                'target-bind-dn',
                null,
                InputOption::VALUE_REQUIRED,
                'DN to bind to the target for seeding + workload',
                self::DEFAULT_TARGET_BIND_DN,
            )
            ->addOption(
                'target-bind-password',
                null,
                InputOption::VALUE_REQUIRED,
                'Password paired with --target-bind-dn',
                self::DEFAULT_TARGET_BIND_PASSWORD,
            )
            ->addOption(
                'target-run-bind-dn',
                null,
                InputOption::VALUE_REQUIRED,
                'DN the workload binds to the target as, subject to its access control (defaults to --target-bind-dn)',
            )
            ->addOption(
                'target-run-bind-password',
                null,
                InputOption::VALUE_REQUIRED,
                'Password paired with --target-run-bind-dn',
            )
            ->addOption(
                'target-sort-ordering-rule',
                null,
                InputOption::VALUE_REQUIRED,
                'Ordering rule the target\'s sorted searches name for sn, for a schema that declares none',
            )
            ->addOption(
                'target-password-hash',
                null,
                InputOption::VALUE_REQUIRED,
                'Where the target\'s seeded passwords get their hash: ' . self::enumChoices(SeedPasswordSource::cases()),
                SeedPasswordSource::Ssha->value,
            )
            ->addOption(
                'target-base-dn',
                null,
                InputOption::VALUE_REQUIRED,
                'Target base DN below which the bench subtree is created',
                self::DEFAULT_TARGET_BASE_DN,
            )
            ->addOption(
                'target-label',
                null,
                InputOption::VALUE_REQUIRED,
                'Display name for the target server in the report (e.g. OpenLDAP)',
                self::DEFAULT_TARGET_LABEL,
            )
            ->addOption(
                'skip-target',
                null,
                InputOption::VALUE_NONE,
                'Skip the target run (source-only)',
            )
            ->addOption(
                'skip-source',
                null,
                InputOption::VALUE_NONE,
                'Skip the source run (target-only)',
            )
            ->addOption(
                'no-cleanup',
                null,
                InputOption::VALUE_NONE,
                'Leave the bench subtrees in place after the run',
            )
            ->addOption(
                'output',
                null,
                InputOption::VALUE_REQUIRED,
                'Report format: ' . self::enumChoices(OutputFormat::cases()),
                OutputFormat::Text->value,
            )
            ->addOption(
                'no-jit',
                null,
                InputOption::VALUE_NONE,
                'Disable the function JIT on the driver and its worker processes (default: enabled).',
            )
            ->addOption(
                'search-size-limit',
                null,
                InputOption::VALUE_REQUIRED,
                'Per-request size limit applied to search-list and search-sub ops (0 = unlimited)',
                (string) SearchSettings::DEFAULT_SIZE_LIMIT,
            )
            ->addOption(
                'search-value',
                null,
                InputOption::VALUE_REQUIRED,
                'cn prefix the subtree searches filter on (default: one matching about a thousand seeded entries)',
            )
            ->addOption(
                'driver-processes',
                null,
                InputOption::VALUE_REQUIRED,
                'Number of OS-level driver processes to fan out (each runs --clients coroutines). '
                . 'Use >1 to escape the single-process bench client throughput ceiling.',
                '1',
            );
    }

    protected function execute(
        InputInterface $input,
        OutputInterface $output,
    ): int {
        $progress = $this->progressChannel($output);
        $skipTarget = (bool) $input->getOption('skip-target');
        $skipSource = (bool) $input->getOption('skip-source');

        if ($skipTarget && $skipSource) {
            $output->writeln('<error>Both --skip-target and --skip-source are set; nothing to run.</error>');

            return Command::INVALID;
        }

        try {
            $params = $this->resolveParams($input);
            $targetSide = $this->sideFromOptions(
                $input,
                'target',
            );
            $sourceSide = $this->sideFromOptions(
                $input,
                'source',
            );
        } catch (InvalidArgumentException $e) {
            $output->writeln('<error>Configuration error: ' . $e->getMessage() . '</error>');

            return Command::INVALID;
        }

        $targetRun = null;
        $sourceRun = null;
        $benches = [];

        // Both sides are contacted first: seeding one side is wasted work if the other turns out to be unreachable.
        $unreachable = $this->unreachableSides(
            array_values(array_filter([
                $skipTarget ? null : $targetSide,
                $skipSource ? null : $sourceSide,
            ])),
            $params['tls'],
        );

        if ($unreachable !== []) {
            foreach ($unreachable as $reason) {
                $output->writeln('<error>' . $reason . '</error>');
            }
            $output->writeln(
                '<comment>This command benchmarks running servers rather than starting them. Bring the bench stack up '
                . 'with "composer profile-up" (or use "composer compare-ldap", which does both), point --source-port / '
                . '--target-port at your own servers, or pass --skip-target / --skip-source to run one side.</comment>',
            );

            return Command::FAILURE;
        }

        try {
            if (!$skipTarget) {
                $targetRun = $this->runSide(
                    $output,
                    $progress,
                    $targetSide,
                    $params,
                    $benches,
                );
            }
            if (!$skipSource) {
                $sourceRun = $this->runSide(
                    $output,
                    $progress,
                    $sourceSide,
                    $params,
                    $benches,
                );
            }
        } catch (Throwable $e) {
            $output->writeln('<error>Benchmark failed: ' . $e->getMessage() . '</error>');

            return Command::FAILURE;
        } finally {
            $this->teardownBenches($progress, $benches, (bool) $input->getOption('no-cleanup'));
        }

        $format = $this->requireString($input, 'output');
        $report = new ComparisonReport(
            target: $targetRun?->snapshot,
            source: $sourceRun?->snapshot,
            format: $format,
            targetLabel: $targetSide->label,
            sourceLabel: $sourceSide->label,
            targetAccessProblems: $targetRun->accessProblems ?? [],
            sourceAccessProblems: $sourceRun->accessProblems ?? [],
            window: $params['duration'],
            targetBindCostMs: $targetRun?->bindCostMs,
            sourceBindCostMs: $sourceRun?->bindCostMs,
        );
        $report->render($output);

        return $report->invalidReasons() === []
            ? Command::SUCCESS
            : Command::FAILURE;
    }

    /**
     * @param list<BenchSide> $sides
     * @return list<string> one message per side that could not be reached, empty when all are usable
     */
    private function unreachableSides(
        array $sides,
        TlsMode $tls,
    ): array {
        $reasons = [];

        foreach ($sides as $side) {
            $bench = null;

            try {
                // StartTLS connects as the bench is made, which fails here for an unreachable side.
                $bench = $this->makeBench(
                    $side,
                    $tls,
                );
                $bench->preflight();
                $bench->assertBindable(
                    $side->runBindDn,
                    $side->runBindPassword,
                );
            } catch (Throwable $e) {
                $reasons[] = $e->getMessage();
            } finally {
                $bench?->close();
            }
        }

        return $reasons;
    }

    private function makeBench(
        BenchSide $side,
        TlsMode $tls,
    ): TargetBench {
        return new TargetBench(
            host: $side->host,
            port: $side->port,
            bindDn: $side->bindDn,
            bindPassword: $side->bindPassword,
            rootBaseDn: $side->baseDn,
            tls: $tls,
        );
    }

    /**
     * @param array{duration: ?int, ops: ?int, mix: string, tls: TlsMode, clients: int, warmup: int, rngSeed: ?int, seedEntries: int, seedGroups: int, seedGroupSize: int, jit: bool, searchSizeLimit: int, searchValue: string, driverProcesses: int} $params
     * @param list<TargetBench> $benches
     */
    private function runSide(
        OutputInterface $output,
        OutputInterface $progress,
        BenchSide $side,
        array $params,
        array &$benches,
    ): SideRun {
        $bench = $this->makeBench(
            $side,
            $params['tls'],
        );
        $benches[] = $bench;

        $bench->ensureSubtree();

        // The workload's binds run as this identity, whose password should cost what a seeded person's does.
        if ($side->passwords === SeedPasswordSource::Server && $side->runBindDn !== $side->bindDn) {
            $bench->hashPasswordThroughServer(
                $side->runBindDn,
                $side->runBindPassword,
            );
        }

        $bench->assertWritableBy(
            $side->runBindDn,
            $side->runBindPassword,
        );

        $this->seedSide(
            $progress,
            $side,
            $bench,
            $params['seedEntries'],
            $params['seedGroups'],
            $params['seedGroupSize'],
        );

        $accessProblems = $params['seedEntries'] > 0
            ? $bench->accessProblemsFor(
                $side->runBindDn,
                $side->runBindPassword,
            )
            : ['had nothing seeded to check access control against'];
        $bindCostMs = $this->measureBindCost(
            $progress,
            $side,
            $bench,
            $params['seedEntries'],
        );

        $config = $this->buildConfig(
            $side,
            $bench,
            $params,
        );

        $progress->writeln(sprintf(
            'Running workload against %s...',
            $side->label,
        ));

        $snapshot = $params['driverProcesses'] === 1
            ? (new Driver($config))->run($output)
            : (new MultiDriverCoordinator($params['driverProcesses']))->run(
                $config,
                $progress,
            );

        $this->renderSingleRun(
            $output,
            $side->label,
            $snapshot,
            $config,
            sprintf('%s load test', $side->label),
            true,
        );

        return new SideRun(
            $snapshot,
            $accessProblems,
            $bindCostMs,
        );
    }

    private function measureBindCost(
        OutputInterface $progress,
        BenchSide $side,
        TargetBench $bench,
        int $seedEntries,
    ): ?float {
        if ($seedEntries < 1) {
            return null;
        }
        [$personDn, $personPassword] = $bench->seededPersonCredentials();
        $bindCostMs = $bench->bindCost(
            $personDn,
            $personPassword,
        );

        $progress->writeln(sprintf(
            '%s bind cost: %.2f ms (median bind as a seeded person).',
            $side->label,
            $bindCostMs,
        ));

        return $bindCostMs;
    }

    private function seedSide(
        OutputInterface $progress,
        BenchSide $side,
        TargetBench $bench,
        int $seedEntries,
        int $seedGroups,
        int $seedGroupSize,
    ): void {
        $progress->writeln(sprintf(
            'Seeding %s bench subtree %s with %d entries (+ cn=alice), passwords hashed by %s...',
            $side->label,
            $bench->benchBaseDn,
            $seedEntries,
            $side->passwords->value,
        ));

        $start = microtime(true);
        $bench->seed(
            $bench->seedPasswords($side->passwords),
            $seedEntries,
            $seedGroups,
            $seedGroupSize,
        );
        $elapsed = microtime(true) - $start;

        $progress->writeln(sprintf(
            '%s seed complete in %.1fs.',
            $side->label,
            $elapsed,
        ));
    }

    /**
     * @param array{duration: ?int, ops: ?int, mix: string, tls: TlsMode, clients: int, warmup: int, rngSeed: ?int, seedEntries: int, seedGroups: int, seedGroupSize: int, jit: bool, searchSizeLimit: int, searchValue: string, driverProcesses: int} $params
     */
    private function buildConfig(
        BenchSide $side,
        TargetBench $bench,
        array $params,
    ): Config {
        return new Config(
            // Backend/runner are FreeDSx-internal knobs; the driver only connects to host:port, so external runs pass
            // innocuous placeholders that satisfy validation without affecting the workload.
            server: new ServerSettings(
                backend: Backend::Sqlite,
                runner: RunnerMode::Pcntl,
                mode: ServerMode::External,
                host: $side->host,
                port: $side->port,
                tls: $params['tls'],
            ),
            run: new RunSettings(
                clients: $params['clients'],
                duration: $params['duration'],
                ops: $params['ops'],
                warmup: $params['warmup'],
                mix: $params['mix'],
                rngSeed: $params['rngSeed'],
                jit: $params['jit'],
            ),
            // External mode never seeds, so this only tells the workload how many fixtures its filters may target.
            seed: new SeedSettings(
                entries: $params['seedEntries'],
                groups: $params['seedGroups'],
                groupSize: $params['seedGroupSize'],
            ),
            directory: new DirectorySettings(
                bindDn: $side->runBindDn,
                bindPassword: $side->runBindPassword,
                baseDn: $bench->benchBaseDn,
                writeBase: $bench->writeBaseDn,
            ),
            search: new SearchSettings(
                sizeLimit: $params['searchSizeLimit'],
                value: $params['searchValue'],
                sortOrderingRule: $side->sortOrderingRule,
            ),
        );
    }

    /**
     * @param list<TargetBench> $benches
     */
    private function teardownBenches(
        OutputInterface $progress,
        array $benches,
        bool $noCleanup,
    ): void {
        foreach ($benches as $bench) {
            if (!$noCleanup) {
                $progress->writeln(sprintf(
                    'Cleaning up bench subtree at %s...',
                    $bench->benchBaseDn,
                ));
                try {
                    $bench->cleanup();
                } catch (Throwable $e) {
                    $progress->writeln('<comment>Cleanup warning: ' . $e->getMessage() . '</comment>');
                }
            }
            $bench->close();
        }
    }

    private function sideFromOptions(
        InputInterface $input,
        string $prefix,
    ): BenchSide {
        $bindDn = $this->requireString($input, "{$prefix}-bind-dn");
        $bindPassword = $this->requireString($input, "{$prefix}-bind-password");
        $runBindDn = $this->optionalString(
            $input,
            "{$prefix}-run-bind-dn",
        );

        return new BenchSide(
            label: $this->requireString($input, "{$prefix}-label"),
            host: $this->requireString($input, "{$prefix}-host"),
            port: $this->requireInt($input, "{$prefix}-port"),
            bindDn: $bindDn,
            bindPassword: $bindPassword,
            baseDn: $this->requireString($input, "{$prefix}-base-dn"),
            runBindDn: $runBindDn ?? $bindDn,
            runBindPassword: $runBindDn === null
                ? $bindPassword
                : $this->requireString($input, "{$prefix}-run-bind-password"),
            sortOrderingRule: $this->optionalString(
                $input,
                "{$prefix}-sort-ordering-rule",
            ),
            passwords: $this->requireEnum(
                $input,
                "{$prefix}-password-hash",
                SeedPasswordSource::class,
            ),
        );
    }

    /**
     * @return array{duration: ?int, ops: ?int, mix: string, tls: TlsMode, clients: int, warmup: int, rngSeed: ?int, seedEntries: int, seedGroups: int, seedGroupSize: int, jit: bool, searchSizeLimit: int, searchValue: string, driverProcesses: int}
     */
    private function resolveParams(InputInterface $input): array
    {
        $opsOpt = $input->getOption('ops');
        $durationOpt = $input->getOption('duration');
        $ops = $this->parseInt($opsOpt, 'ops');

        if ($durationOpt !== null) {
            $duration = $this->parseInt($durationOpt, 'duration');
        } elseif ($ops !== null) {
            $duration = null;
        } else {
            $duration = 15;
        }

        $driverProcesses = $this->requireInt($input, 'driver-processes');
        if ($driverProcesses < 1) {
            throw new InvalidArgumentException('--driver-processes must be >= 1.');
        }
        $features = $this->requireEnum(
            $input,
            'features',
            FeatureLevel::class,
        );

        return [
            'duration' => $duration,
            'ops' => $ops,
            'mix' => $this->optionalString(
                $input,
                'mix',
            ) ?? $features->mix(),
            'tls' => $this->optionalEnum(
                $input,
                'tls',
                TlsMode::class,
            ) ?? $features->tls(),
            'clients' => $this->requireInt($input, 'clients'),
            'warmup' => $this->requireInt($input, 'warmup'),
            'rngSeed' => $this->parseInt($input->getOption('rng-seed'), 'rng-seed'),
            'seedEntries' => $this->requireInt($input, 'seed-entries'),
            'seedGroups' => $this->requireInt($input, 'seed-groups'),
            'seedGroupSize' => $this->requireInt($input, 'seed-group-size'),
            'jit' => !(bool) $input->getOption('no-jit'),
            'searchSizeLimit' => $this->requireInt($input, 'search-size-limit'),
            'searchValue' => $this->optionalString(
                $input,
                'search-value',
            ) ?? SearchSettings::valueFor($this->requireInt(
                $input,
                'seed-entries',
            )),
            'driverProcesses' => $driverProcesses,
        ];
    }

    private function renderSingleRun(
        OutputInterface $output,
        string $label,
        StatsSnapshot $snapshot,
        Config $config,
        ?string $subject = null,
        bool $external = false,
    ): void {
        $output->writeln('');
        $output->writeln(sprintf('--- %s results ---', $label));
        (new Report(
            $config,
            new WorkloadMix($config->run->mix),
            $snapshot,
            $subject,
            $external,
        ))->render($output);
    }

    private function progressChannel(OutputInterface $output): OutputInterface
    {
        if ($output instanceof ConsoleOutputInterface) {
            return $output->getErrorOutput();
        }

        return $output;
    }

    private function requireInt(
        InputInterface $input,
        string $name,
    ): int {
        $value = $this->parseInt($input->getOption($name), $name);

        if ($value === null) {
            throw new InvalidArgumentException("--{$name} is required.");
        }

        return $value;
    }

    private function parseInt(
        mixed $value,
        string $name,
    ): ?int {
        if ($value === null) {
            return null;
        }

        if (!is_string($value) || !preg_match('/^-?\d+$/', $value)) {
            $display = is_scalar($value)
                ? (string) $value
                : get_debug_type($value);

            throw new InvalidArgumentException("--{$name} must be an integer, got \"{$display}\".");
        }

        return (int) $value;
    }
}
