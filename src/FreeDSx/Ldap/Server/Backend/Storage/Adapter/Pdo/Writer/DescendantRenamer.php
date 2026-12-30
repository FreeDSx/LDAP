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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryWriteDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SubtreeRename;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;

use function array_chunk;
use function count;
use function mb_strlen;
use function sprintf;

/**
 * Re-keys the entries beneath a renamed entry, within the transaction that renames it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DescendantRenamer
{
    /**
     * Entries per statement, well inside the placeholder limits of every supported driver.
     */
    private const BATCH_SIZE = 500;

    public function __construct(
        private PdoConnection $connection,
        private PdoEntryWriteDialectInterface $dialect,
        private DescendantScope $scope,
    ) {}

    /**
     * Finds every entry first, since a changed DN no longer leads to the entries below it.
     */
    public function rename(SubtreeRename $rename): void
    {
        $dnParams = $this->dnParams($rename);
        $batches = array_chunk(
            $this->idsBeneath($rename->lcFrom),
            self::BATCH_SIZE,
        );

        foreach ($batches as $ids) {
            $this->connection->execute(
                $this->dialect->queryRenameIn(count($ids)),
                [
                    ...$dnParams,
                    ...$ids,
                ],
            );
        }
    }

    /**
     * @throws DnTooLongException when a renamed descendant exceeds the maximum supported DN length
     */
    public function assertRenamedFit(SubtreeRename $rename): void
    {
        $row = $this->connection
            ->execute(
                $this->dialect->queryDescendantExceedsDnLength($this->scope),
                [
                    $this->scope->bindingFor($rename->lcTo),
                    Dn::MAX_LENGTH,
                    Dn::MAX_LENGTH,
                ],
            )
            ->fetch();

        if ($row !== false) {
            throw new DnTooLongException(sprintf(
                'The resulting DN exceeds the maximum supported length of %d bytes.',
                Dn::MAX_LENGTH,
            ));
        }
    }

    /**
     * @return list<int>
     */
    private function idsBeneath(string $lcBase): array
    {
        $found = $this->connection->execute(
            $this->dialect->queryDescendantIds($this->scope),
            [$this->scope->bindingFor($lcBase)],
        );
        $ids = [];

        while (($id = $found->fetchIntColumn()) !== null) {
            $ids[] = $id;
        }

        return $ids;
    }

    /**
     * The DN lengths are counted in characters, matching what the dialect's SUBSTR and length functions slice on.
     *
     * @return list<string|int>
     */
    private function dnParams(SubtreeRename $rename): array
    {
        $storedLength = mb_strlen(
            $rename->fromDisplay,
            'UTF-8',
        );
        $canonicalLength = mb_strlen(
            $rename->lcFrom,
            'UTF-8',
        );

        return [
            $storedLength,
            $rename->fromDisplay,
            $storedLength,
            $rename->toDisplay,
            $canonicalLength,
            $rename->lcTo,
            $canonicalLength,
            $rename->lcTo,
            $canonicalLength,
            $rename->lcTo,
        ];
    }
}
