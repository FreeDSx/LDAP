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

namespace FreeDSx\Ldap\Server\PasswordModify\Target;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use SensitiveParameter;

use function array_values;
use function stripos;

/**
 * A node's own entry, whose password the manager asked the node to change.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeRotationTarget extends TargetEntry
{
    public function __construct(Entry $entry)
    {
        // Held to the policy's rules for a reset, as those for an own change could refuse what the manager asked for.
        parent::__construct(
            $entry,
            isSelf: false,
        );
    }

    /**
     * Whether the password is one the node can already bind with.
     */
    public function holds(
        #[SensitiveParameter]
        string $password,
        PasswordStorageService $passwordStorage,
    ): bool {
        foreach ($this->storedPasswords() as $stored) {
            if ($passwordStorage->verify($password, $stored)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Fails the write once another has replaced the password or used the request.
     */
    public function changesStoring(string $encoded): array
    {
        $stored = $this->storedPasswords();
        // A node that binds with SCRAM could not bind again with a password stored any other way.
        self::assertKeepsVerifier(
            $stored,
            $encoded,
        );

        return [
            Change::delete(
                AttributeTypeOid::NAME_USER_PASSWORD,
                ...$stored,
            ),
            Change::add(
                AttributeTypeOid::NAME_USER_PASSWORD,
                $encoded,
            ),
            Change::reset(NodeEntry::ATTRIBUTE_ROTATION_REQUESTED),
        ];
    }

    /**
     * @return list<string>
     */
    private function storedPasswords(): array
    {
        return array_values($this->entry->get(
            AttributeTypeOid::NAME_USER_PASSWORD,
            strict: true,
        )?->getValues() ?? []);
    }

    /**
     * @param list<string> $stored
     *
     * @throws OperationException
     */
    private static function assertKeepsVerifier(
        array $stored,
        string $encoded,
    ): void {
        if (self::isVerifier($encoded)) {
            return;
        }

        foreach ($stored as $value) {
            if (!self::isVerifier($value)) {
                continue;
            }

            throw new OperationException(
                'The node password policy would replace a SCRAM-SHA-256 verifier with another scheme.',
                ResultCode::UNWILLING_TO_PERFORM,
            );
        }
    }

    private static function isVerifier(string $value): bool
    {
        return stripos(
            $value,
            PasswordStorageScheme::ScramSha256->value,
        ) === 0;
    }
}
