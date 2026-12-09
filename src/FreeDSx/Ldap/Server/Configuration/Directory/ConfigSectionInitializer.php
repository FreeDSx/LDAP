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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DrainableWritesInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\ServerOptions;

/**
 * Stores each section the directory owns from the configured options once, and warns when they later differ.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigSectionInitializer implements DirectoryInitializerInterface
{
    public function __construct(
        private WriteEntryInterface $writes,
        private ReadEntryInterface $storage,
        private ConfigSections $sections,
        private ServerOptions $options,
        private EventLogger $events,
    ) {}

    /**
     * @throws InvalidArgumentException when a stored section holds a value it does not accept
     */
    public function initialize(): void
    {
        try {
            foreach ($this->sections->all() as $section) {
                $this->seed($section);
            }
        } finally {
            $this->drainWrites();
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function seed(ConfigSectionInterface $section): void
    {
        $seed = $section->seed($this->options);

        try {
            $this->writes->insert($seed);
        } catch (EntryAlreadyExistsException) {
            $this->warnWhenOverridden(
                $section,
                $seed,
            );
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private function warnWhenOverridden(
        ConfigSectionInterface $section,
        Entry $seed,
    ): void {
        $stored = $this->storage->find($section->dn()->normalize());

        if ($stored === null) {
            return;
        }

        $served = clone $this->options;
        $section->applyTo(
            $served,
            $stored,
        );
        if ($section->seed($served)->toArray() === $seed->toArray()) {
            return;
        }

        $this->events->record(
            ServerEvent::ConfigOverridden,
            [EventContext::DN => $section->dn()->toString()],
        );
    }

    private function drainWrites(): void
    {
        if ($this->writes instanceof DrainableWritesInterface) {
            $this->writes->drainWrites();
        }
    }
}
