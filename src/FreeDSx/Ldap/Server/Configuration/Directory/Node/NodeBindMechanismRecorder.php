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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Token\SystemToken;
use FreeDSx\Sasl\Mechanism\MechanismName;

/**
 * Keeps the SASL mechanism each node last bound with on its entry, written only when it changes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeBindMechanismRecorder
{
    public function __construct(private WriteHandlerInterface $writes) {}

    /**
     * @param ?MechanismName $mechanism Null for a simple bind, which clears the one recorded.
     *
     * @throws OperationException
     */
    public function record(
        Dn $dn,
        NodeIdentity $node,
        ?MechanismName $mechanism,
    ): void {
        if ($node->bindMechanism === $mechanism?->value) {
            return;
        }

        $this->writes->handle(
            new UpdateCommand(
                $dn,
                [self::changeTo($mechanism)],
            ),
            WriteContext::bookkeeping(
                new SystemToken(),
                new ControlBag(),
            ),
        );
    }

    private static function changeTo(?MechanismName $mechanism): Change
    {
        return $mechanism === null
            ? Change::reset(NodeEntry::ATTRIBUTE_BIND_MECHANISM)
            : Change::replace(
                NodeEntry::ATTRIBUTE_BIND_MECHANISM,
                $mechanism->value,
            );
    }
}
