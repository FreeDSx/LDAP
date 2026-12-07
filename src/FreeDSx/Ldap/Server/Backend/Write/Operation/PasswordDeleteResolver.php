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
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\AccessControl\Subject\MatchesBoundIdentity;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use SensitiveParameter;

use function array_filter;
use function array_push;
use function array_replace;
use function array_unique;
use function array_values;
use function count;
use function in_array;

/**
 * Names the stored userPassword values a self modify deletes by their cleartext.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordDeleteResolver
{
    use MatchesBoundIdentity;

    public function __construct(private PasswordStorageService $passwordStorage) {}

    /**
     * @param list<string> $stored The userPassword values the entry holds before the modify.
     */
    public function resolve(
        UpdateCommand $command,
        array $stored,
        WriteContext $context,
    ): UpdateCommand {
        // Another identity keeps the exact match, leaving its deletes no way to test guesses against the stored values.
        if ($stored === [] || !$this->isBoundIdentity($context->getToken(), $command->dn)) {
            return $command;
        }

        $deletes = $this->leadingDeletes($command);
        $matches = $this->matchesFor(
            $this->valuesOf($deletes),
            $stored,
            $command->dn,
        );
        if ($matches === null || $matches === []) {
            return $command;
        }

        return new UpdateCommand(
            $command->dn,
            array_replace(
                $command->changes,
                $this->resolvedChanges(
                    $deletes,
                    $matches,
                ),
            ),
            $command->systemChanges,
        );
    }

    /**
     * The userPassword deletes ahead of any value the modify sets, the only ones still naming what the entry stores.
     *
     * @return array<array-key, Change>
     */
    private function leadingDeletes(UpdateCommand $command): array
    {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);
        $deletes = [];

        foreach ($command->changes as $key => $change) {
            if (!$change->getAttribute()->equals($password)) {
                continue;
            }
            if ($change->getType() !== Change::TYPE_DELETE) {
                break;
            }
            $deletes[$key] = $change;
        }

        return $deletes;
    }

    /**
     * @param array<array-key, Change> $deletes
     *
     * @return list<string>
     */
    private function valuesOf(array $deletes): array
    {
        $values = [];

        foreach ($deletes as $change) {
            array_push(
                $values,
                ...$change->getAttribute()->getValues(),
            );
        }

        return array_values(array_unique($values));
    }

    /**
     * Checking stops at the first value naming nothing, since that value fails the modify as it was sent.
     *
     * @param list<string> $values
     * @param list<string> $stored
     *
     * @return ?array<string, list<string>>
     */
    private function matchesFor(
        #[SensitiveParameter]
        array $values,
        array $stored,
        Dn $owner,
    ): ?array {
        // More values than stored passwords cannot each name one, and bcrypt reads too little of a value to refuse them.
        if (count($values) > count($stored)) {
            return null;
        }

        $matches = [];

        foreach ($values as $value) {
            $named = $this->storedNamedBy(
                $value,
                $stored,
                $owner,
            );
            if ($named === []) {
                return null;
            }
            $matches[$value] = $named;
        }

        return $matches;
    }

    /**
     * @param list<string> $stored
     *
     * @return list<string>
     */
    private function storedNamedBy(
        #[SensitiveParameter]
        string $value,
        array $stored,
        Dn $owner,
    ): array {
        if (in_array($value, $stored, true)) {
            return [$value];
        }

        return array_values(array_filter(
            $stored,
            fn(string $held): bool => $this->passwordStorage->verify(
                $value,
                $held,
                $owner,
            ),
        ));
    }

    /**
     * @param array<array-key, Change> $deletes
     * @param array<string, list<string>> $matches
     *
     * @return array<array-key, Change>
     */
    private function resolvedChanges(
        array $deletes,
        array $matches,
    ): array {
        $resolved = [];

        foreach ($deletes as $key => $change) {
            $values = [];
            foreach ($change->getAttribute()->getValues() as $value) {
                array_push(
                    $values,
                    ...($matches[$value] ?? [$value]),
                );
            }
            $resolved[$key] = $this->deleteOf(
                $change,
                $values,
            );
        }

        return $resolved;
    }

    /**
     * @param list<string> $values
     */
    private function deleteOf(
        Change $change,
        array $values,
    ): Change {
        // A copy keeps the client's own change holding the values it sent.
        $attribute = clone $change->getAttribute();
        $attribute->set(...array_values(array_unique($values)));

        return Change::delete($attribute);
    }
}
