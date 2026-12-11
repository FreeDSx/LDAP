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

namespace Tests\Performance\FreeDSx\Ldap\Report;

use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Output\OutputInterface;
use Tests\Performance\FreeDSx\Ldap\Config;
use Tests\Performance\FreeDSx\Ldap\Config\OutputFormat;
use Tests\Performance\FreeDSx\Ldap\Config\ServerMode;
use Tests\Performance\FreeDSx\Ldap\Stats\StatsSnapshot;
use Tests\Performance\FreeDSx\Ldap\Workload\Mix\WorkloadMix;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationRegistry;

/**
 * Formats a StatsSnapshot as either a human-readable table or machine-readable JSON.
 */
final class Report
{
    private const HEADERS = [
        'Operation',
        'Count',
        'Errors',
        'Ops/sec',
        'Min',
        'p50',
        'p95',
        'p99',
        'Max',
        'Mean',
    ];

    private const FEATURE_LABELS = [
        'password_hash' => 'Password hash',
        'password_policy' => 'Password policy',
        'journal' => 'Journal',
    ];

    public function __construct(
        private readonly Config $config,
        private readonly WorkloadMix $mix,
        private readonly StatsSnapshot $snapshot,
        private readonly ?string $subject = null,
        private readonly bool $external = false,
    ) {}

    public function render(OutputInterface $output): void
    {
        if ($this->config->output === OutputFormat::Json) {
            $output->writeln($this->renderJson());

            return;
        }

        $this->renderText($output);
    }

    private function renderText(OutputInterface $output): void
    {
        $output->writeln($this->renderBanner());
        $output->writeln('');

        $table = new Table($output);
        $table->setHeaders(self::HEADERS);
        foreach ($this->snapshot->operations() as $op) {
            $table->addRow($this->textRow($op));
        }
        $table->render();

        $output->writeln('');
        $output->writeln($this->renderTotals());

        if ($this->snapshot->hasThinTails()) {
            $output->writeln(sprintf(
                'p95 and p99 show "-" below %d and %d samples; run a focused --mix to measure a rare op\'s tail.',
                StatsSnapshot::samplesFor(95),
                StatsSnapshot::samplesFor(99),
            ));
        }

        $substitutions = $this->renderSubstitutions();
        if ($substitutions !== '') {
            $output->writeln($substitutions);
        }
    }

    /**
     * @return list<string>
     */
    private function textRow(string $op): array
    {
        $stats = $this->snapshot->latencyStats($op);

        return [
            $op,
            (string) $this->snapshot->successCount($op),
            (string) $this->snapshot->errorCount($op),
            number_format($this->snapshot->throughput($op), 2),
            self::formatNanos($stats['min']),
            self::formatNanos($stats['p50']),
            self::formatNanos($stats['p95']),
            self::formatNanos($stats['p99']),
            self::formatNanos($stats['max']),
            self::formatNanos($stats['mean']),
        ];
    }

    private function renderBanner(): string
    {
        $run = $this->config->run;
        $duration = $run->duration !== null
            ? sprintf('%ds', $run->duration)
            : sprintf('%d ops/client', $run->ops);

        $title = $this->subject ?? 'FreeDSx LDAP load test';

        $lines = [
            $title,
            str_repeat('=', strlen($title)),
        ];

        // Backend/runner are FreeDSx-internal knobs, so they are omitted when reporting an external (non-FreeDSx) server.
        $lines[] = $this->external
            ? sprintf(
                'Clients: %d   Duration: %s   Warmup: %ds   Elapsed: %.1fs',
                $run->clients,
                $duration,
                $run->warmup,
                $this->snapshot->elapsedSeconds,
            )
            : sprintf(
                'Backend: %s (%s runner)   Clients: %d   Duration: %s   Warmup: %ds   Elapsed: %.1fs',
                $this->config->server->backend->value,
                $this->config->server->runner->value,
                $run->clients,
                $duration,
                $run->warmup,
                $this->snapshot->elapsedSeconds,
            );

        // A compared server seeds its own content, which these settings do not describe.
        if (!$this->external) {
            $lines[] = $this->describeSeed();
        }

        if ($this->spawnedServer()) {
            $lines[] = $this->describeFeatures();
        }

        $lines[] = sprintf(
            'Mix: %s',
            $this->mix->describe(),
        );
        $lines[] = sprintf(
            'Search value: %s',
            $this->config->search->value,
        );

        if ($this->runsOnOneSwooleWorker()) {
            $lines[] = 'Note: this platform gives every connection to one Swoole worker, whatever the worker count.';
        }

        return implode(PHP_EOL, $lines);
    }

    private function runsOnOneSwooleWorker(): bool
    {
        return $this->spawnedServer()
            && $this->config->server->runner === RunnerMode::Swoole
            && !(new SystemResources())->spreadsSharedPortConnections();
    }

    /**
     * Whether the harness started the server, which is the only case its hashing, policy and journal settings describe.
     */
    private function spawnedServer(): bool
    {
        return !$this->external
            && $this->config->server->mode === ServerMode::Spawn;
    }

    private function describeSeed(): string
    {
        $seed = $this->config->seed;

        return sprintf(
            'Seed: %d %s entries   Filler attributes: %d   Groups: %d of %d members',
            $seed->entries,
            $seed->profile->value,
            $seed->attributes,
            $seed->groups,
            $seed->groupSize,
        );
    }

    private function describeFeatures(): string
    {
        $parts = ['TLS: ' . $this->config->server->tls->value];

        foreach ($this->serverFeatureFields() as $field => $value) {
            $parts[] = self::FEATURE_LABELS[$field] . ': ' . $value;
        }

        return implode(
            '   ',
            $parts,
        );
    }

    /**
     * A seed without passwords stores no hash, which leaves the scheme out.
     *
     * @return array<key-of<self::FEATURE_LABELS>, string>
     */
    private function serverFeatureFields(): array
    {
        if (!$this->spawnedServer()) {
            return [];
        }

        $server = $this->config->server;
        $hash = $this->config->seed->profile->seedsPasswords()
            ? ['password_hash' => $server->passwordHash->value]
            : [];

        return [
            ...$hash,
            'password_policy' => $server->passwordPolicy->value,
            'journal' => $server->journal->value,
        ];
    }

    private function renderTotals(): string
    {
        $total = $this->snapshot->totalSuccess();
        $errors = $this->snapshot->totalErrors();
        $attempted = $total + $errors;
        $errPct = $attempted > 0 ? ($errors / $attempted) * 100 : 0.0;

        $line = sprintf(
            'Total: %d ops in %.1fs  |  Throughput: %s ops/sec  |  Errors: %d (%.3f%%)',
            $total,
            $this->snapshot->elapsedSeconds,
            number_format($this->snapshot->overallThroughput(), 1),
            $errors,
            $errPct,
        );

        $line .= $this->renderBarrenOps();
        $topErrs = $this->snapshot->topErrorClasses();

        if ($topErrs === []) {
            return $line;
        }

        $parts = [];
        foreach ($topErrs as $err) {
            $short = self::shortClass($err['class']);
            $parts[] = "{$short} ({$err['count']})";
        }

        return $line . PHP_EOL . 'Top errors: ' . implode(', ', $parts);
    }

    private function renderBarrenOps(): string
    {
        $barren = $this->snapshot->opsReturningNothing(OperationRegistry::namesFlagged(OperationFlag::ReturnsEntries));

        if ($barren === []) {
            return '';
        }

        return PHP_EOL . sprintf(
            'INVALID: %s returned no entries at all; the numbers above measure nothing.',
            implode(', ', $barren),
        );
    }

    private function renderSubstitutions(): string
    {
        if ($this->snapshot->substituted === []) {
            return '';
        }

        $parts = [];
        foreach ($this->snapshot->substituted as $pair => $count) {
            $parts[] = "{$pair} ({$count})";
        }

        return 'Substituted (write op converted when the worker had nothing to draw from): ' . implode(', ', $parts);
    }

    private function renderJson(): string
    {
        $ops = [];
        foreach ($this->snapshot->operations() as $op) {
            $stats = $this->snapshot->latencyStats($op);
            $ops[$op] = [
                'count' => $this->snapshot->successCount($op),
                'errors' => $this->snapshot->errorCount($op),
                'throughput' => $this->snapshot->throughput($op),
                'latency_ns' => $stats,
            ];
        }

        return json_encode([
            'config' => [
                'backend' => $this->config->server->backend->value,
                'runner' => $this->config->server->runner->value,
                'clients' => $this->config->run->clients,
                'duration' => $this->config->run->duration,
                'ops' => $this->config->run->ops,
                'warmup' => $this->config->run->warmup,
                'mix' => $this->mix->weights(),
                'host' => $this->config->server->host,
                'port' => $this->config->server->port,
                'seed' => [
                    'entries' => $this->config->seed->entries,
                    'profile' => $this->config->seed->profile->value,
                    'attributes' => $this->config->seed->attributes,
                    'groups' => $this->config->seed->groups,
                    'group_size' => $this->config->seed->groupSize,
                ],
                'tls' => $this->config->server->tls->value,
                ...$this->serverFeatureFields(),
                'search_value' => $this->config->search->value,
            ],
            'elapsed_seconds' => $this->snapshot->elapsedSeconds,
            'operations' => $ops,
            'totals' => [
                'success' => $this->snapshot->totalSuccess(),
                'errors' => $this->snapshot->totalErrors(),
                'throughput' => $this->snapshot->overallThroughput(),
            ],
            'top_error_classes' => $this->snapshot->topErrorClasses(),
            'substituted' => $this->snapshot->substituted,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    private static function formatNanos(?int $nanos): string
    {
        if ($nanos === null || $nanos === 0) {
            return '-';
        }

        return sprintf('%.2fms', $nanos / 1_000_000);
    }

    private static function shortClass(string $fqcn): string
    {
        $pos = strrpos($fqcn, '\\');

        return $pos === false ? $fqcn : substr($fqcn, $pos + 1);
    }
}
