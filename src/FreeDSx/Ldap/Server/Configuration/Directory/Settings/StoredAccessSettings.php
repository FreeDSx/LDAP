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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\CommittedReadsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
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
    public function __construct(
        private ReadEntryInterface $storage,
        private CommittedReadsInterface $reads,
        private AccessSection $section,
    ) {}

    /**
     * @throws OperationException when they cannot be read, as deciding by older ones could allow what was withdrawn
     */
    public function current(): AccessSettings
    {
        try {
            // A connection may be asked midway through a search or write, whose snapshot can predate the change.
            $entry = $this->reads->committed(
                fn(): ?Entry => $this->storage->find($this->section->dn()->normalize()),
            );

            if ($entry !== null) {
                return $this->section->settingsOf($entry);
            }
        } catch (Throwable $e) {
            self::failUnavailable($e);
        }

        self::failUnavailable();
    }

    /**
     * @throws OperationException
     */
    private static function failUnavailable(?Throwable $previous = null): never
    {
        throw new OperationException(
            'The access settings could not be read.',
            ResultCode::UNAVAILABLE,
            $previous,
        );
    }
}
