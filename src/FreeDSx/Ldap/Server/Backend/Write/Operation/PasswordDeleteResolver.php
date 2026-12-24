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
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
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
    ): ResolvedPasswordDeletes {
        // Another identity keeps the exact match, leaving its deletes no way to test guesses against the stored values.
        if ($stored === [] || !$this->isBoundIdentity($context->getToken(), $command->dn)) {
            return new ResolvedPasswordDeletes($command);
        }

        $deletes = $this->leadingDeletes($command);
        $values = $this->valuesOf($deletes);

        // More values than stored passwords cannot each name one, and bcrypt reads too little of a value to refuse them.
        if ($values === [] || count($values) > count($stored)) {
            return new ResolvedPasswordDeletes($command);
        }

        return $this->resolvedFrom(
            $command,
            $deletes,
            $this->matchesFor(
                $values,
                $stored,
                $command->dn,
            ),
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
            // A value under an option is never a credential and verifies nothing.
            if (!$change->getAttribute()->equals($password, strict: true)) {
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
     * Every value is verified before any is judged, which keeps a right guess from taking longer than a wrong one.
     *
     * @param list<string> $values
     * @param list<string> $stored
     *
     * @return array<string, list<string>>
     */
    private function matchesFor(
        #[SensitiveParameter]
        array $values,
        array $stored,
        Dn $owner,
    ): array {
        $matches = [];

        foreach ($values as $value) {
            $matches[$value] = $this->storedNamedBy(
                $value,
                $stored,
                $owner,
            );
        }

        return $matches;
    }

    /**
     * Resolving stops at the first value naming nothing, leaving its change and those after it as sent.
     *
     * @param array<array-key, Change> $deletes
     * @param array<string, list<string>> $matches
     */
    private function resolvedFrom(
        UpdateCommand $command,
        array $deletes,
        array $matches,
    ): ResolvedPasswordDeletes {
        $resolved = [];

        foreach ($deletes as $key => $change) {
            $values = [];
            foreach ($change->getAttribute()->getValues() as $value) {
                // Deletes ahead stay resolved, leaving the modify to fail at this guess whatever else the account holds.
                if ($matches[$value] === []) {
                    return new ResolvedPasswordDeletes(
                        $this->withChanges(
                            $command,
                            $resolved,
                        ),
                        $key,
                    );
                }
                array_push(
                    $values,
                    ...$matches[$value],
                );
            }
            $resolved[$key] = $this->deleteOf(
                $change,
                $values,
            );
        }

        return new ResolvedPasswordDeletes($this->withChanges(
            $command,
            $resolved,
        ));
    }

    /**
     * @param array<array-key, Change> $resolved
     */
    private function withChanges(
        UpdateCommand $command,
        array $resolved,
    ): UpdateCommand {
        return new UpdateCommand(
            $command->dn,
            array_replace(
                $command->changes,
                $resolved,
            ),
            $command->systemChanges,
        );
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
