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

namespace FreeDSx\Ldap\Server\Config\Replication;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;

use function preg_match;
use function strtolower;

/**
 * The name of a server in a replication topology, the same name in any case.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NodeId
{
    /**
     * The id names a node's entry as its cn, which X.520 bounds at 64 characters.
     */
    private const LABEL = '/^[A-Za-z0-9_-]{1,64}$/D';

    /**
     * @param string $value One to 64 letters, digits, hyphens and underscores, other than "local".
     *
     * @throws InvalidArgumentException
     */
    public function __construct(private string $value)
    {
        if (!self::isValid($value)) {
            throw new InvalidArgumentException(
                'A node id must be 1 to 64 letters, digits, hyphens or underscores, other than "local".',
            );
        }
    }

    /**
     * The origin of a server with no replication role is "local", which no node may also claim.
     */
    public static function isValid(string $value): bool
    {
        return preg_match(
            self::LABEL,
            $value,
        ) === 1 && !ReplicaId::local()->equals(new ReplicaId(strtolower($value)));
    }

    /**
     * The origin of the changes this node authors, folded since an origin is compared byte for byte.
     */
    public function toOrigin(): ReplicaId
    {
        return new ReplicaId(strtolower($this->value));
    }

    public function toString(): string
    {
        return $this->value;
    }
}
