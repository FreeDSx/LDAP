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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Policy;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\DeleteRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;

use function sprintf;
use function str_starts_with;
use function strtolower;

/**
 * What may be written to the entries holding the password policies every server shares.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PolicyRegistrations
{
    private const SETTING_PREFIX = 'pwd';

    /**
     * Whether the request adds, changes or removes a shared policy.
     */
    public function permits(RequestInterface $request): bool
    {
        return match (true) {
            $request instanceof AddRequest => PolicyEntry::isShared($request->getEntry()->getDn()),
            $request instanceof ModifyRequest,
            $request instanceof DeleteRequest => PolicyEntry::isShared($request->getDn()),
            default => false,
        };
    }

    /**
     * Refuses an entry that would be stored as a shared policy without being one a bind can be held to.
     *
     * @throws OperationException
     */
    public function assertValid(Entry $entry): void
    {
        if (!PolicyEntry::isShared($entry->getDn())) {
            return;
        }

        foreach ($entry->getAttributes() as $attribute) {
            self::assertUntagged($attribute);
        }

        try {
            PolicyEntry::read($entry);
        } catch (InvalidArgumentException $e) {
            throw new OperationException(
                $e->getMessage(),
                ResultCode::CONSTRAINT_VIOLATION,
                $e,
            );
        }
    }

    /**
     * A setting under an option would look like it applies while every bind ignores it.
     *
     * @throws OperationException
     */
    private static function assertUntagged(Attribute $attribute): void
    {
        $isSetting = str_starts_with(
            strtolower($attribute->getName()),
            self::SETTING_PREFIX,
        );

        if (!$isSetting || !$attribute->hasOptions()) {
            return;
        }

        throw new OperationException(
            sprintf(
                'The password policy setting "%s" cannot carry options.',
                $attribute->getName(),
            ),
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }
}
