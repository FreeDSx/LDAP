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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;

use function strcasecmp;

/**
 * What may be written to the entries holding the schema sets every server shares.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaRegistrations
{
    /**
     * Whether the request adds, describes or removes a schema set.
     *
     * @throws OperationException when it would change anything of a stored set but its description
     */
    public function permits(RequestInterface $request): bool
    {
        if ($request instanceof AddRequest) {
            return SchemaEntry::isSchema($request->getEntry()->getDn());
        }
        if ($request instanceof ModifyRequest && SchemaEntry::isSchema($request->getDn())) {
            self::assertOnlyDescribes($request->getChanges());

            return true;
        }

        return $request instanceof DeleteRequest
            && SchemaEntry::isSchema($request->getDn());
    }

    /**
     * @param array<Change> $changes
     *
     * @throws OperationException
     */
    private static function assertOnlyDescribes(array $changes): void
    {
        foreach ($changes as $change) {
            $name = $change->getAttribute()->getName();

            if (strcasecmp($name, AttributeTypeOid::NAME_DESCRIPTION) === 0) {
                continue;
            }

            throw new OperationException(
                'Only the description of a stored schema can be changed.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }
}
