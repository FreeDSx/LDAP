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

namespace FreeDSx\Ldap\Server\Config\Stored\Access;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;

/**
 * What a stored access rule allows or denies.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum AccessRight: string
{
    case Search = 'search';

    case Compare = 'compare';

    case Add = 'add';

    case Modify = 'modify';

    case Delete = 'delete';

    case Rename = 'rename';

    /**
     * Seeing the values of attributes.
     */
    case Read = 'read';

    /**
     * Naming attributes in a search filter.
     */
    case Filter = 'filter';

    /**
     * Seeing and filtering on attributes the schema marks confidential.
     */
    case ReadConfidential = 'readConfidential';

    /**
     * Moving entries into a container.
     */
    case MoveIn = 'moveIn';

    /**
     * Moving entries out of a container.
     */
    case MoveOut = 'moveOut';

    /**
     * Sending a control.
     */
    case Control = 'control';

    /**
     * Sending an extended operation.
     */
    case Extended = 'extended';

    /**
     * @internal
     */
    public function takesTarget(): bool
    {
        return match ($this) {
            self::Filter,
            self::ReadConfidential,
            self::Extended => false,
            default => true,
        };
    }

    /**
     * @internal
     */
    public function takesAttributes(): bool
    {
        return match ($this) {
            self::Add,
            self::Modify,
            self::Read,
            self::Filter,
            self::ReadConfidential => true,
            default => false,
        };
    }

    /**
     * The controls or extended operations the server asks the rules about.
     *
     * @internal
     *
     * @return list<string>
     */
    public function oids(): array
    {
        return match ($this) {
            self::Control => [
                ...ControlRule::PRIVILEGED,
                Control::OID_PROXY_AUTHORIZATION,
            ],
            self::Extended => ExtendedOperationRule::PRIVILEGED,
            default => [],
        };
    }

    /**
     * @internal
     */
    public function takesOids(): bool
    {
        return $this->oids() !== [];
    }

    /**
     * Whether it is decided for the entry under its new DN as well as its old one.
     *
     * @internal
     */
    public function changesDn(): bool
    {
        return $this === self::Rename || $this->isMove();
    }

    /**
     * Whether one rule may hold both rights.
     *
     * @internal
     */
    public function mayShareARuleWith(self $other): bool
    {
        if ($this === $other) {
            return true;
        }
        if ($this->takesOids() || $other->takesOids()) {
            return false;
        }

        return $this->isMove() === $other->isMove();
    }

    private function isMove(): bool
    {
        return $this === self::MoveIn || $this === self::MoveOut;
    }
}
