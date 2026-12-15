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

namespace FreeDSx\Ldap\Server\PasswordModify\NewPassword;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadablePasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeSecret;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;

use function bin2hex;
use function intdiv;
use function max;
use function min;
use function random_bytes;
use function substr;

/**
 * Generates a random password for an entry, as long as its password policy requires and longer still for a node.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PasswordGenerator
{
    public const DEFAULT_LENGTH = 16;

    /**
     * @param positive-int $maxLength The longest password the server verifies.
     */
    public function __construct(
        private readonly PasswordPolicyResolver $resolver,
        private readonly int $maxLength,
    ) {}

    /**
     * @throws UnreadablePasswordPolicyException when the governing policy entry is not a usable policy.
     * @throws OperationException when no password could meet both the policy and the length limit.
     */
    public function generateFor(Entry $entry): string
    {
        $length = $this->lengthFor(
            $entry,
            $this->resolver->resolveFor($entry),
        );
        $bytes = intdiv(
            $length + 1,
            2,
        );

        return substr(
            bin2hex(random_bytes($bytes)),
            0,
            $length,
        );
    }

    /**
     * @return positive-int
     *
     * @throws OperationException
     */
    private function lengthFor(
        Entry $entry,
        ?PasswordPolicy $policy,
    ): int {
        $least = NodeEntry::isNode($entry->getDn())
            ? NodeSecret::GENERATED_LENGTH
            : self::DEFAULT_LENGTH;
        $length = max(
            $least,
            $policy?->quality->minLength ?? 0,
        );
        $most = min(
            $this->maxLength,
            $policy?->quality->maxLength ?? $this->maxLength,
        );

        // Refused before generating, as a policy can ask for more than any password the server would verify.
        if ($length > $most) {
            throw new OperationException(
                'The password policy asks for a longer password than the server can generate.',
                ResultCode::CONSTRAINT_VIOLATION,
            );
        }

        return $length;
    }
}
