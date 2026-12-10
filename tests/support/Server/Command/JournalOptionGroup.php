<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditSinkInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\JsonLinesAuditSink;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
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

    /**
     * Serve sync to consumers, which records every write to the journal as a side effect.
     */
    private const SYNC = 'sync';

    /**
     * Record every write for auditing, without serving sync.
     */
    private const AUDIT = 'audit';

    /**
     * The value when --journal is absent; passing it without one means {@see self::SYNC}.
     */
    private const OFF = 'off';

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'journal',
                null,
                InputOption::VALUE_OPTIONAL,
                sprintf(
                    'Record writes to the change journal: "%s" also serves them to consumers, "%s" only logs them',
                    self::SYNC,
                    self::AUDIT,
                ),
                self::OFF,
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

        if ($mode === self::SYNC) {
            $options->setReplicationConfig(SyncOptionGroup::provider());
        }
        if ($mode !== self::AUDIT && !$retention->hasLimits()) {
            return;
        }

        $options->setChangeJournalConfig(new ChangeJournalConfig(
            $retention,
            $mode === self::AUDIT ? $this->auditSink() : null,
        ));
    }

    /**
     * @throws InvalidOptionException when the mode is unknown, or serves sync to a server told not to.
     */
    private function mode(InputInterface $input): string
    {
        // Symfony hands back null when the option is passed without a value.
        $mode = $input->getOption('journal') ?? self::SYNC;

        if (!in_array($mode, [self::SYNC, self::AUDIT, self::OFF], true)) {
            throw new InvalidOptionException(sprintf(
                'Invalid --journal value: %s. Expected one of: %s, %s, %s.',
                is_string($mode) ? $mode : gettype($mode),
                self::SYNC,
                self::AUDIT,
                self::OFF,
            ));
        }
        if ($mode === self::SYNC && $input->hasOption('no-provider') && $input->getOption('no-provider') === true) {
            throw new InvalidOptionException('Invalid --journal value: sync. It serves sync, which --no-provider refuses.');
        }

        return $mode;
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
     * Audit mode journals without a replication role and serves nothing to consumers.
     */
    private function auditSink(): AuditSinkInterface
    {
        return new JsonLinesAuditSink(AppendOnlyFile::fromPath(TestWorker::path('audit.jsonl')));
    }
}
