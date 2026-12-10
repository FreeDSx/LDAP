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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use LogicException;

/**
 * Routes a write command to the appropriate entry-level operation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class WriteEntryOperationHandler
{
    private UpdateOperation $update;

    private MoveOperation $move;

    public function __construct(
        EqualityComparatorResolver $equalityResolver,
        RdnAttributeValues $rdnValues,
    ) {
        $this->update = new UpdateOperation($equalityResolver);
        $this->move = new MoveOperation($rdnValues);
    }

    public function apply(
        Entry $entry,
        WriteRequestInterface $command,
    ): Entry {
        return match (true) {
            $command instanceof UpdateCommand => $this->update->execute(
                $entry,
                $command,
            ),
            // A move alters the entry it is given before building the moved one.
            $command instanceof MoveCommand => $this->move->execute(
                $entry->makeCopy(),
                $command,
            ),
            default => throw new LogicException(
                sprintf('No entry operation handler for %s', $command::class),
            ),
        };
    }
}
