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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeSecret;
use FreeDSx\Ldap\Server\Token\PrivilegedTokenInterface;
use SensitiveParameter;

use function array_diff;
use function array_push;
use function array_values;
use function count;
use function sprintf;

/**
 * Refuses userPassword values a bind could not verify within the limits, or that the writer may not supply.
 *
 * Note: How many values an entry holds bounds what one failed bind can cost.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredPasswordGuard
{
    /**
     * @param positive-int $maxValues
     */
    public function __construct(
        private PasswordStorageService $passwordStorage,
        private int $maxValues = 1,
        private bool $allowPreHashed = false,
        private ?SubjectMatcherInterface $administrators = null,
    ) {}

    /**
     * The userPassword values an entry holds, under any options.
     *
     * @return list<string>
     */
    public function valuesOf(Entry $entry): array
    {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            if ($attribute->equals($password)) {
                array_push(
                    $values,
                    ...array_values($attribute->getValues()),
                );
            }
        }

        return $values;
    }

    /**
     * Refuses a pre-hashed userPassword value a modify names, from a writer who may not supply one, before it applies.
     *
     * @throws OperationException
     */
    public function assertNamesNoPreHashedValue(
        UpdateCommand $command,
        WriteContext $context,
    ): void {
        // Checked before the changes apply, whose matching of a stored form would answer the password apart from a guess.
        if (!$this->namesPreHashedValue($command) || $this->mayNamePreHashed($context, $command->dn)) {
            return;
        }

        $this->refusePreHashed();
    }

    /**
     * @param list<string> $heldBefore The values the entry held before the write; it may keep these as they are.
     *
     * @throws OperationException
     */
    public function assertStorable(
        Entry $entry,
        array $heldBefore,
        WriteContext $context,
    ): void {
        $values = $this->valuesOf($entry);

        // Only a write adding values is held to the limit; an entry already over it can still be written.
        if (count($values) > $this->maxValues && count($values) > count($heldBefore)) {
            throw new OperationException(
                sprintf(
                    'The attribute "%s" holds more values than the %d allowed.',
                    AttributeTypeOid::NAME_USER_PASSWORD,
                    $this->maxValues,
                ),
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }

        $supplied = array_diff(
            $values,
            $heldBefore,
        );

        foreach ($supplied as $value) {
            $this->assertSupplied(
                $value,
                $entry->getDn(),
                $context,
            );
        }
    }

    /**
     * @throws OperationException
     */
    private function assertSupplied(
        string $value,
        Dn $dn,
        WriteContext $context,
    ): void {
        if (!$this->passwordStorage->hasScheme($value)) {
            $this->assertNotEmpty(
                $value,
                $context,
            );
            $this->assertCleartextLength($value);
            NodeSecret::assertLongEnough(
                $dn,
                $value,
            );

            return;
        }
        // The server hashes a node's password only after it has checked the cleartext itself.
        if (!$context->storesServerHashedPassword()) {
            NodeSecret::refusePreHashedFor($dn);
        }
        if (!$this->passwordStorage->isWithinLimits($value)) {
            throw new OperationException(
                sprintf(
                    'A pre-hashed "%s" value asks for more work than the configured hash limits allow.',
                    AttributeTypeOid::NAME_USER_PASSWORD,
                ),
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }
        if ($this->mayNamePreHashed($context, $dn)) {
            return;
        }

        $this->refusePreHashed();
    }

    private function namesPreHashedValue(UpdateCommand $command): bool
    {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);

        foreach ($command->changes as $change) {
            if (!$change->getAttribute()->equals($password)) {
                continue;
            }

            foreach ($change->getAttribute()->getValues() as $value) {
                if ($this->passwordStorage->hasScheme($value)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function mayNamePreHashed(
        WriteContext $context,
        Dn $dn,
    ): bool {
        return $this->allowPreHashed
            || $this->isAdministrator(
                $context,
                $dn,
            );
    }

    /**
     * @throws OperationException
     */
    private function refusePreHashed(): never
    {
        throw new OperationException(
            sprintf(
                'A pre-hashed "%s" value is accepted from administrators only.',
                AttributeTypeOid::NAME_USER_PASSWORD,
            ),
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }

    /**
     * Refuses an empty value no bind could present, unless the server itself writes it.
     *
     * @throws OperationException
     */
    private function assertNotEmpty(
        #[SensitiveParameter]
        string $value,
        WriteContext $context,
    ): void {
        if ($value !== '' || $context->isSystem()) {
            return;
        }

        throw new OperationException(
            sprintf(
                'A cleartext "%s" value is empty.',
                AttributeTypeOid::NAME_USER_PASSWORD,
            ),
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }

    /**
     * @throws OperationException
     */
    private function assertCleartextLength(
        #[SensitiveParameter]
        string $value,
    ): void {
        if ($this->passwordStorage->isWithinMaxLength($value)) {
            return;
        }

        throw new OperationException(
            sprintf(
                'A cleartext "%s" value is longer than the configured hash limits allow.',
                AttributeTypeOid::NAME_USER_PASSWORD,
            ),
            ResultCode::CONSTRAINT_VIOLATION,
        );
    }

    /**
     * The server's own writes, the manager, and the configured administrators.
     */
    private function isAdministrator(
        WriteContext $context,
        Dn $dn,
    ): bool {
        $token = $context->getToken();

        if ($context->isSystem() || $token instanceof PrivilegedTokenInterface) {
            return true;
        }

        try {
            return $this->administrators?->matches(
                $token,
                $dn,
            ) === true;
        } catch (SubjectEvaluationException) {
            // An administrators group that cannot be read grants nothing.
            return false;
        }
    }
}
