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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\CommittedReadsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use Throwable;

/**
 * Reads the access settings the directory stores, again on every call.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredAccessSettings
{
    /**
     * @param ?SharedSyncState $copy Whether a replica's copy is complete, or null on a server that owns the settings.
     */
    public function __construct(
        private ReadEntryInterface $storage,
        private CommittedReadsInterface $reads,
        private AccessSection $section,
        private StoredAccessRules $rules,
        private ?SharedSyncState $copy = null,
    ) {}

    /**
     * The settings stored now, or null while a replica is part way through copying them.
     *
     * @throws OperationException when they cannot be read, as deciding by older ones could allow what was withdrawn
     */
    public function current(): ?AccessSettings
    {
        try {
            // A connection may be asked midway through a search or write, whose snapshot can predate the change.
            return $this->reads->committed($this->stored(...));
        } catch (Throwable $e) {
            throw new OperationException(
                'The access settings could not be read.',
                ResultCode::UNAVAILABLE,
                $e,
            );
        }
    }

    /**
     * @throws InvalidArgumentException when they are missing, or hold a value that is not accepted
     */
    private function stored(): ?AccessSettings
    {
        if ($this->isCopyPartial()) {
            return null;
        }

        try {
            $settings = $this->read();
        } catch (InvalidArgumentException $e) {
            if (!$this->isCopyPartial()) {
                throw $e;
            }

            return null;
        }

        // A refresh that began during the read may have changed only some of what was read.
        return $this->isCopyPartial()
            ? null
            : $settings;
    }

    /**
     * @throws InvalidArgumentException
     */
    private function read(): AccessSettings
    {
        $entry = $this->storage->find($this->section->dn()->normalize());

        if ($entry === null) {
            throw new InvalidArgumentException('The access settings are not stored.');
        }

        return $this->section
            ->settingsOf($entry)
            ->withRules(...$this->rules->read()->rules);
    }

    /**
     * @phpstan-impure
     */
    private function isCopyPartial(): bool
    {
        return $this->copy?->isComplete() === false;
    }
}
