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

namespace Tests\Performance\FreeDSx\Ldap;

use InvalidArgumentException;
use Tests\Performance\FreeDSx\Ldap\Config\DirectorySettings;
use Tests\Performance\FreeDSx\Ldap\Config\OutputFormat;
use Tests\Performance\FreeDSx\Ldap\Config\RunSettings;
use Tests\Performance\FreeDSx\Ldap\Config\SearchSettings;
use Tests\Performance\FreeDSx\Ldap\Config\SeedSettings;
use Tests\Performance\FreeDSx\Ldap\Config\ServerSettings;
use Tests\Performance\FreeDSx\Ldap\Workload\Mix\WorkloadMix;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationFlag;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationRegistry;
use Tests\Support\FreeDSx\Ldap\Seed\SeedProfile;

/**
 * Immutable configuration for the load-test driver, one part per concern, each validating its own settings.
 */
final readonly class Config
{
    public function __construct(
        public ServerSettings $server,
        public RunSettings $run = new RunSettings(),
        public SeedSettings $seed = new SeedSettings(),
        public DirectorySettings $directory = new DirectorySettings(),
        public SearchSettings $search = new SearchSettings(),
        public OutputFormat $output = OutputFormat::Text,
    ) {
        $this->assertGroupsSeeded();
        $this->assertPeopleSeeded();
    }

    /**
     * Every class a serialized Config holds, for a reader that restricts what it unserializes.
     *
     * @return list<class-string>
     */
    public static function serializedClasses(): array
    {
        return [
            self::class,
            ServerSettings::class,
            RunSettings::class,
            SeedSettings::class,
            DirectorySettings::class,
            SearchSettings::class,
        ];
    }

    public function withRun(RunSettings $run): self
    {
        return new self(
            server: $this->server,
            run: $run,
            seed: $this->seed,
            directory: $this->directory,
            search: $this->search,
            output: $this->output,
        );
    }

    private function assertPeopleSeeded(): void
    {
        $personOps = OperationRegistry::namesFlagged(OperationFlag::BindsAsPerson);

        if (!(new WorkloadMix($this->run->mix))->drawsAny($personOps)) {
            return;
        }

        if ($this->seed->entries < 1 || $this->seed->profile !== SeedProfile::Person) {
            throw new InvalidArgumentException(sprintf(
                'The mix draws an op that binds as a seeded person. Seed at least one entry with --seed-profile=%s.'
                . ' Person ops: %s.',
                SeedProfile::Person->value,
                implode(
                    ', ',
                    $personOps,
                ),
            ));
        }
    }

    private function assertGroupsSeeded(): void
    {
        $groupOps = OperationRegistry::namesFlagged(OperationFlag::NeedsGroups);

        if (!(new WorkloadMix($this->run->mix))->drawsAny($groupOps)) {
            return;
        }

        if ($this->seed->groups < 1) {
            throw new InvalidArgumentException(sprintf(
                'The mix draws a group op. Set --seed-groups to at least 1. Group ops: %s.',
                implode(
                    ', ',
                    $groupOps,
                ),
            ));
        }

        // Members are drawn from the seeded entries the groups were not seeded holding.
        if ($this->seed->groupSize >= $this->seed->entries) {
            throw new InvalidArgumentException(
                '--seed-entries must exceed --seed-group-size, or no member is left to add.',
            );
        }
    }
}
