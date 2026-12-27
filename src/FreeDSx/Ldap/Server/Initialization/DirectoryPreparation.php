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

namespace FreeDSx\Ldap\Server\Initialization;

use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;

/**
 * Readies the directory a server holds, whether the process serves it or only seeds, replays, dumps or rebuilds it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class DirectoryPreparation implements DirectoryPreparationInterface
{
    private bool $preparedToWrite = false;

    /**
     * @param list<RequirementInterface> $requirements What any use of the directory needs of the configuration.
     * @param list<RequirementInterface> $writeRequirements What a write needs of it besides.
     * @param list<DirectoryInitializerInterface> $writePreconditions What the storage needs before any write.
     * @param list<DirectoryInitializerInterface> $serverContent What the server builds and owns, only when serving.
     * @param list<RequirementInterface> $reloadRequirements What a reload needs of it besides.
     */
    public function __construct(
        private readonly array $requirements,
        private readonly array $writeRequirements,
        private readonly array $writePreconditions,
        private readonly array $serverContent,
        private readonly array $reloadRequirements,
        private readonly StartupTaskRunnerInterface $startupTasks,
    ) {}

    public function prepareToRead(): void
    {
        self::assertMet($this->requirements);
    }

    public function prepareToWrite(): void
    {
        if ($this->preparedToWrite) {
            return;
        }
        $this->assertRequirementsMet();
        $this->initialize($this->writePreconditions);
        $this->preparedToWrite = true;
    }

    public function prepareToServe(): void
    {
        $this->prepareToWrite();
        $this->initialize($this->serverContent);
    }

    public function prepareToReload(): void
    {
        $this->assertRequirementsMet();
        self::assertMet($this->reloadRequirements);
    }

    private function assertRequirementsMet(): void
    {
        self::assertMet($this->requirements);
        self::assertMet($this->writeRequirements);
    }

    /**
     * @param list<DirectoryInitializerInterface> $initializers
     */
    private function initialize(array $initializers): void
    {
        if ($initializers === []) {
            return;
        }

        // The runner provides the runtime context the storage writes need, such as a coroutine under Swoole.
        $this->startupTasks->run(static function () use ($initializers): void {
            foreach ($initializers as $initializer) {
                $initializer->initialize();
            }
        });
    }

    /**
     * @param list<RequirementInterface> $requirements
     */
    private static function assertMet(array $requirements): void
    {
        foreach ($requirements as $requirement) {
            $requirement->assertMet();
        }
    }
}
