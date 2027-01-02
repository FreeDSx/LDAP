<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\AuditSinkInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit\JsonLinesAuditSink;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\System\Files\AppendOnlyFile;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\AuditLogFile;

/**
 * What the change journal records writes for.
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
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $mode = $this->mode($input);

        if ($mode->servesSync()) {
            SyncOptionGroup::serveAsProvider($options);
        }
        if ($mode->recordsAudit()) {
            $options->setChangeJournalConfig(new ChangeJournalConfig($this->auditSink()));
        }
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
     * Audit alone journals without a replication role and serves nothing to consumers.
     */
    private function auditSink(): AuditSinkInterface
    {
        return new JsonLinesAuditSink(AppendOnlyFile::fromPath((new AuditLogFile())->path));
    }
}
