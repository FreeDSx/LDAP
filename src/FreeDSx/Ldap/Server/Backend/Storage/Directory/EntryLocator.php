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

namespace FreeDSx\Ldap\Server\Backend\Storage\Directory;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnexpectedValueException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;

use function array_slice;
use function count;
use function implode;
use function sprintf;

/**
 * Locates an entry, or raises the result code its absence or presence calls for.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class EntryLocator
{
    public function __construct(
        private ReadEntryInterface $storage,
        private NamingContextRegistry $namingContexts,
    ) {}

    /**
     * @throws OperationException
     */
    public function findOrFail(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): Entry {
        $entry = $this->storage->find(
            $dn,
            $projection,
        );

        if ($entry === null) {
            $this->throwNoSuchObject($dn);
        }

        return $entry;
    }

    /**
     * @throws OperationException
     */
    public function throwNoSuchObject(Dn $dn): never
    {
        throw new OperationException(
            sprintf('No such object: %s', $dn->toString()),
            ResultCode::NO_SUCH_OBJECT,
            null,
            $this->findMatchedDn($dn),
        );
    }

    /**
     * @throws OperationException
     */
    public function throwEntryAlreadyExists(Dn $dn): never
    {
        throw new OperationException(
            sprintf('Entry already exists: %s', $dn->toString()),
            ResultCode::ENTRY_ALREADY_EXISTS,
        );
    }

    /**
     * Walks down from the naming context root to find the deepest existing ancestor (RFC 4511 §4.1.9).
     */
    private function findMatchedDn(Dn $dn): ?Dn
    {
        $context = $this->namingContexts->contextOf($dn);

        if ($context === null) {
            return null;
        }

        try {
            $rawPieces = $dn->toArray();
            $normPieces = $dn->normalize()->toArray();
            $suffix = $context->suffix()->normalize();
            $suffixCount = count($suffix->toArray());
        } catch (InvalidArgumentException|UnexpectedValueException) {
            return null;
        }

        $depth = count($rawPieces);

        if ($depth <= $suffixCount || count($normPieces) !== $depth) {
            return null;
        }

        if (!$this->storage->exists($suffix)) {
            return null;
        }

        $matchedCount = $suffixCount;
        $candidateNorm = $suffix->toString();

        for ($i = $depth - $suffixCount - 1; $i >= 1; $i--) {
            $candidateNorm = $normPieces[$i]->toString() . ',' . $candidateNorm;

            if (!$this->storage->exists(Dn::fromCanonical($candidateNorm))) {
                break;
            }

            $matchedCount = $depth - $i;
        }

        $matchedPieces = array_slice(
            $rawPieces,
            $depth - $matchedCount,
        );

        return new Dn(implode(
            ',',
            $matchedPieces,
        ));
    }
}
