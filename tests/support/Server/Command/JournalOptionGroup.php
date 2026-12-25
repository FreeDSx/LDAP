<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditSinkInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\JsonLinesAuditSink;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\System\Files\AppendOnlyFile;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * What the change journal records writes for, and how many records it keeps.
 */
final class JournalOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'journal',
                null,
                InputOption::VALUE_REQUIRED,
                sprintf(
                    'Record writes to the change journal (%s): sync also serves them to consumers, audit only logs '
                    . 'them, both does both',
                    self::enumChoices(JournalMode::cases()),
                ),
                JournalMode::Off->value,
            )
            ->addOption(
                'journal-retention',
                null,
                InputOption::VALUE_REQUIRED,
                'Keep at most this many change-journal records, which runs the periodic retention sweep',
                '',
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $mode = $this->mode($input);
        $retention = $this->retention($input);

        if ($mode->servesSync()) {
            SyncOptionGroup::serveAsProvider($options);
        }
        if (!$mode->recordsAudit() && !$retention->hasLimits()) {
            return;
        }

        $options->setChangeJournalConfig(new ChangeJournalConfig($mode->recordsAudit() ? $this->auditSink() : null));
        $this->keepOnly(
            $retention,
            $options->getInitialSettings(),
        );
    }

    /**
     * Limits the retention, leaving the other replication settings as another group gave them.
     */
    private function keepOnly(
        RetentionPolicy $retention,
        InitialSettings $initial,
    ): void {
        $replication = $initial->getReplication();

        $initial->setReplication(new ReplicationSettings(
            $replication->isRequireConfidentiality(),
            $replication->getPollInterval(),
            $replication->getForwardInterval(),
            $retention,
        ));
    }

    /**
     * @throws InvalidOptionException when the mode is unknown, or serves sync to a server told not to.
     */
    private function mode(InputInterface $input): JournalMode
    {
        $value = $this->getStringOption(
            $input,
            'journal',
        );
        $mode = JournalMode::tryFrom($value) ?? throw new InvalidOptionException(sprintf(
            'Invalid --journal value: %s. Expected one of: %s.',
            $value,
            self::enumChoices(JournalMode::cases()),
        ));
        if (!$mode->servesSync() || !$input->hasOption('no-provider') || $input->getOption('no-provider') !== true) {
            return $mode;
        }

        throw new InvalidOptionException("Invalid --journal value: {$value}. It serves sync, which --no-provider refuses.");
    }

    /**
     * @throws InvalidOptionException when the record cap is not a positive count.
     */
    private function retention(InputInterface $input): RetentionPolicy
    {
        $retention = $this->getStringOption(
            $input,
            'journal-retention',
        );
        if ($retention === '') {
            return new RetentionPolicy();
        }

        $maxRecords = (int) $retention;

        if ($maxRecords < 1) {
            throw new InvalidOptionException(
                "Invalid --journal-retention value: {$retention}. Expected a positive number of records.",
            );
        }

        return new RetentionPolicy(maxRecords: $maxRecords);
    }

    /**
     * Audit alone journals without a replication role and serves nothing to consumers.
     */
    private function auditSink(): AuditSinkInterface
    {
        return new JsonLinesAuditSink(AppendOnlyFile::fromPath(TestWorker::path('audit.jsonl')));
    }
}
