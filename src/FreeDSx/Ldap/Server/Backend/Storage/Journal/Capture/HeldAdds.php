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

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Server\System\Files\TemporaryLines;
use Generator;

use function count;
use function json_decode;
use function json_encode;

use const JSON_THROW_ON_ERROR;

/**
 * The adds of a bulk load that wait to be journaled.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class HeldAdds
{
    private const ADDS_PER_APPEND = 900;

    private ?TemporaryLines $lines = null;

    /**
     * Hold adds from here on, without any that were held before.
     *
     * @throws StorageIoException
     */
    public function start(): void
    {
        try {
            $this->lines = TemporaryLines::create();
        } catch (FileException $e) {
            $this->failToHold($e);
        }
    }

    public function isHolding(): bool
    {
        return $this->lines !== null;
    }

    /**
     * @throws StorageIoException
     */
    public function hold(PendingChange $add): void
    {
        if ($this->lines === null) {
            $this->failToHold();
        }

        try {
            $this->lines->append($this->toLine($add));
        } catch (FileException $e) {
            $this->failToHold($e);
        }
    }

    /**
     * Journal what was held, in the order it was added, and stop holding.
     *
     * @throws StorageIoException
     */
    public function appendTo(ChangeJournalInterface $journal): void
    {
        if ($this->lines === null) {
            return;
        }
        $adds = [];

        foreach ($this->addsIn($this->lines) as $add) {
            $adds[] = $add;

            if (count($adds) === self::ADDS_PER_APPEND) {
                $journal->appendAll($adds);
                $adds = [];
            }
        }
        $journal->appendAll($adds);
        $this->lines = null;
    }

    /**
     * @return Generator<int, PendingChange>
     * @throws StorageIoException
     */
    private function addsIn(TemporaryLines $lines): Generator
    {
        try {
            foreach ($lines->read() as $line) {
                yield $this->toAdd($line);
            }
        } catch (FileException $e) {
            $this->failToHold($e);
        }
    }

    private function toLine(PendingChange $add): string
    {
        return json_encode(
            [
                $add->dn->toString(),
                $add->entryUuid,
                $add->authzId->toString(),
            ],
            JSON_THROW_ON_ERROR,
        );
    }

    private function toAdd(string $line): PendingChange
    {
        /** @var array{string, string, string} $add */
        $add = json_decode(
            $line,
            associative: true,
            flags: JSON_THROW_ON_ERROR,
        );
        [$dn, $entryUuid, $authzId] = $add;

        return new PendingChange(
            changeType: ChangeType::Add,
            dn: new Dn($dn),
            entryUuid: $entryUuid,
            authzId: AuthzId::fromString($authzId),
        );
    }

    /**
     * @throws StorageIoException
     */
    private function failToHold(?FileException $cause = null): never
    {
        throw new StorageIoException(
            'Unable to keep the journal records of an import until its end.',
            $cause,
        );
    }
}
