<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\FileLdifLoader;
use FreeDSx\Ldap\Ldif\Output\FileLdifOutput;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

/**
 * The entries the directory starts with, the changes replayed onto them and where they are dumped.
 */
final class DirectoryDataOptionGroup implements DirectoryLoaderInterface
{
    use ConsoleOptionsTrait;

    private const SEED_LDIF = __DIR__ . '/../../../resources/seed/server-seed.ldif';

    private const SASL_SEED_LDIF = __DIR__ . '/../../../resources/seed/server-sasl-seed.ldif';

    /**
     * Bytes of padding each description value carries, well under the default value size limit.
     */
    private const PADDING_PER_VALUE = 16_384;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'entries',
                null,
                InputOption::VALUE_REQUIRED,
                'Number of extra entries to seed (used to test paging)',
                '0',
            )
            ->addOption(
                'entry-padding',
                null,
                InputOption::VALUE_REQUIRED,
                'Bytes of description added to each extra entry, so a search can outgrow the socket buffers',
                '0',
            )
            ->addOption(
                'seed',
                null,
                InputOption::VALUE_REQUIRED,
                'Load directory data from an LDIF file via LdapServer::seed() instead of the built-in entries',
                '',
            )
            ->addOption(
                'changes',
                null,
                InputOption::VALUE_REQUIRED,
                'After seeding, replay an LDIF changelog file via LdapServer::applyChanges()',
                '',
            )
            ->addOption(
                'dump',
                null,
                InputOption::VALUE_REQUIRED,
                'After seeding/applying changes, dump the directory to an LDIF file via LdapServer::dump()',
                '',
            );
    }

    public function validate(InputInterface $input): void
    {
        $this->assertReadableWhenGiven(
            $input,
            'seed',
        );
        $this->assertReadableWhenGiven(
            $input,
            'changes',
        );
    }

    /**
     * Seeds the directory unless the last run's database is kept, then replays and dumps as asked.
     */
    public function load(
        InputInterface $input,
        LdapServer $server,
    ): void {
        if (!StorageOptionGroup::keepsDatabase($input)) {
            $this->seed(
                $input,
                $server,
            );
        }

        $changesFile = $this->getStringOption(
            $input,
            'changes',
        );
        if ($changesFile !== '') {
            $server->applyChanges(new FileLdifLoader($changesFile));
        }

        $dumpFile = $this->getStringOption(
            $input,
            'dump',
        );
        if ($dumpFile !== '') {
            $server->dump(new FileLdifOutput($dumpFile));
        }
    }

    private function seed(
        InputInterface $input,
        LdapServer $server,
    ): void {
        $server->seed(new FileLdifLoader($this->seedFile($input)));

        $entries = $this->extraEntries($input);
        if ($entries === []) {
            return;
        }

        // Validation is skipped, since these carry synthetic attributes the configured schema does not cover.
        $server->seedEntries(
            $entries,
            (new SeedOptions())->setIgnoreValidation(true),
        );
    }

    private function seedFile(InputInterface $input): string
    {
        $seedFile = $this->getStringOption(
            $input,
            'seed',
        );
        if ($seedFile !== '') {
            return $seedFile;
        }

        return AuthOptionGroup::usesSasl($input)
            ? self::SASL_SEED_LDIF
            : self::SEED_LDIF;
    }

    /**
     * @return list<Entry>
     */
    private function extraEntries(InputInterface $input): array
    {
        $entries = [];
        if (AuthOptionGroup::usesExternal($input)) {
            $entries[] = Entry::fromArray(
                AuthOptionGroup::EXTERNAL_USER_DN,
                [
                    'cn' => 'extuser',
                    'objectClass' => 'inetOrgPerson',
                    'sn' => 'External',
                    'freeDSxCertificateFingerprint' => TestCertificate::User->fingerprint(),
                ],
            );
        }

        $padding = $this->padding($this->getIntOption(
            $input,
            'entry-padding',
        ));
        $entryCount = $this->getIntOption(
            $input,
            'entries',
        );
        for ($i = 1; $i <= $entryCount; $i++) {
            $entries[] = $this->extraEntry(
                $i,
                $padding,
            );
        }

        return $entries;
    }

    /**
     * The padding as distinct description values, since one value may hold only so much.
     *
     * @return list<string>
     */
    private function padding(int $bytes): array
    {
        $values = [];

        for ($offset = 0; $offset < $bytes; $offset += self::PADDING_PER_VALUE) {
            $values[] = $offset . str_repeat(
                'x',
                min(
                    self::PADDING_PER_VALUE,
                    $bytes - $offset,
                ),
            );
        }

        return $values;
    }

    /**
     * @param list<string> $padding
     */
    private function extraEntry(
        int $number,
        array $padding,
    ): Entry {
        $attributes = [
            'cn' => "entry-{$number}",
            'objectClass' => 'inetOrgPerson',
            'sn' => 'Entry',
            // Must be a type the schema defines, or every assertion on it is Undefined (RFC 4511 4.5.1.7).
            'employeeNumber' => (string) $number,
        ];
        if ($padding !== []) {
            $attributes['description'] = $padding;
        }

        return Entry::fromArray(
            "cn=entry-{$number},dc=foo,dc=bar",
            $attributes,
        );
    }
}
