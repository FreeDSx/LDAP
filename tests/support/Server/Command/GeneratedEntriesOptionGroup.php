<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use Generator;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Exception\InvalidOptionException;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;
use Tests\Support\FreeDSx\Ldap\Seed\SeedDn;
use Tests\Support\FreeDSx\Ldap\Seed\SeedEntryGeneratorInterface;
use Tests\Support\FreeDSx\Ldap\Seed\SeedPasswords;
use Tests\Support\FreeDSx\Ldap\Seed\SeedProfile;

/**
 * Generated people and the load groups that hold them, seeding only what a kept database is missing.
 */
final class GeneratedEntriesOptionGroup implements PasswordSeedingLoaderInterface
{
    use ConsoleOptionsTrait;

    private const COUNT_OPTIONS = [
        'seed-entries',
        'seed-attributes',
        'seed-groups',
        'seed-group-size',
    ];

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'seed-entries',
                null,
                InputOption::VALUE_REQUIRED,
                'Number of additional seed entries to generate',
                '0',
            )
            ->addOption(
                'seed-attributes',
                null,
                InputOption::VALUE_REQUIRED,
                'Filler attributes added to each seed entry to widen the return path (0 = none)',
                '0',
            )
            ->addOption(
                'seed-profile',
                null,
                InputOption::VALUE_REQUIRED,
                sprintf(
                    'Shape of the generated seed entries (%s)',
                    self::enumChoices(SeedProfile::cases()),
                ),
                SeedProfile::Minimal->value,
            )
            ->addOption(
                'seed-groups',
                null,
                InputOption::VALUE_REQUIRED,
                'Number of groups to generate for the group ops (0 = none)',
                '0',
            )
            ->addOption(
                'seed-group-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Members seeded into each generated group',
                '0',
            );
    }

    public function validate(InputInterface $input): void
    {
        foreach (self::COUNT_OPTIONS as $name) {
            $this->assertNotNegative(
                $input,
                $name,
            );
        }
        $this->assertGroupsFitEntries($input);
        $this->profile($input);
    }

    public function load(
        InputInterface $input,
        LdapServer $server,
        SeedPasswords $passwords,
    ): void {
        $generator = $this->profile($input)->generator(
            $this->getIntOption(
                $input,
                'seed-attributes',
            ),
            $passwords,
        );

        // Only a profile built to satisfy the schema is validated; the others exist to widen the return path.
        $server->seedEntries(
            $this->generatedEntries(
                $generator,
                $input,
            ),
            new SeedOptions(
                ignoreValidation: !$generator->isSchemaValid(),
                skipExisting: StorageOptionGroup::keepsDatabase($input),
            ),
        );
    }

    /**
     * @throws InvalidOptionException when a group would hold more people than are generated.
     */
    private function assertGroupsFitEntries(InputInterface $input): void
    {
        $entries = $this->getIntOption(
            $input,
            'seed-entries',
        );
        $groupSize = $this->getIntOption(
            $input,
            'seed-group-size',
        );
        if ($groupSize <= $entries) {
            return;
        }

        throw new InvalidOptionException(
            "Invalid --seed-group-size value: {$groupSize}. Cannot exceed --seed-entries ({$entries}).",
        );
    }

    /**
     * The generated people followed by the load groups, each produced only as it is seeded.
     *
     * @return Generator<Entry>
     */
    private function generatedEntries(
        SeedEntryGeneratorInterface $generator,
        InputInterface $input,
    ): Generator {
        yield from $generator->generate($this->getIntOption(
            $input,
            'seed-entries',
        ));

        $members = $this->groupMembers($this->getIntOption(
            $input,
            'seed-group-size',
        ));
        $groupCount = $this->getIntOption(
            $input,
            'seed-groups',
        );
        for ($number = 0; $number < $groupCount; $number++) {
            yield $this->loadGroup(
                $number,
                $members,
            );
        }
    }

    /**
     * The first $size generated people, which every load group holds.
     *
     * @return list<string>
     */
    private function groupMembers(int $size): array
    {
        $seedDn = new SeedDn();
        $members = [];
        for ($i = 1; $i <= $size; $i++) {
            $members[] = $seedDn->person($i);
        }

        return $members;
    }

    /**
     * @param list<string> $members
     */
    private function loadGroup(
        int $number,
        array $members,
    ): Entry {
        $group = new Entry(
            new Dn('cn=load-group-' . $number . ',' . SeedDn::PEOPLE),
            new Attribute(
                'cn',
                "load-group-{$number}",
            ),
            new Attribute(
                'objectClass',
                'groupOfNames',
            ),
        );
        if ($members === []) {
            return $group;
        }

        $group->add(
            'member',
            ...$members,
        );

        return $group;
    }

    /**
     * @throws InvalidOptionException when the profile is not one of the known shapes.
     */
    private function profile(InputInterface $input): SeedProfile
    {
        $value = $this->getStringOption(
            $input,
            'seed-profile',
        );

        return SeedProfile::tryFrom($value) ?? throw new InvalidOptionException(sprintf(
            'Invalid --seed-profile value: %s. Expected one of: %s.',
            $value,
            self::enumChoices(SeedProfile::cases()),
        ));
    }

    /**
     * @throws InvalidOptionException when the option holds a negative count.
     */
    private function assertNotNegative(
        InputInterface $input,
        string $name,
    ): void {
        $value = $this->getIntOption(
            $input,
            $name,
        );
        if ($value >= 0) {
            return;
        }

        throw new InvalidOptionException("Invalid --{$name} value: {$value}. Must be zero or greater.");
    }
}
