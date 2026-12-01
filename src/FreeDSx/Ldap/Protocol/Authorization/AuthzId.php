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

namespace FreeDSx\Ldap\Protocol\Authorization;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;

use function sprintf;
use function strlen;
use function strncasecmp;
use function substr;

/**
 * An authorization identity in SASL/RFC 4513 form: a typed value plus its "dn:" /"u:" / anonymous form.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AuthzId
{
    private function __construct(
        private AuthzIdType $type,
        private string $value = '',
    ) {}

    public function __toString(): string
    {
        return $this->toString();
    }

    /**
     * Parse the "dn:" / "u:" form; an empty string is the anonymous identity.
     *
     * @throws InvalidArgumentException on an unrecognized (non-dn/u) form
     */
    public static function fromString(string $authzId): self
    {
        return match (true) {
            $authzId === '' => new self(AuthzIdType::Anonymous),
            self::hasPrefix($authzId, AuthzIdType::Dn) => new self(
                AuthzIdType::Dn,
                substr($authzId, strlen(AuthzIdType::Dn->value)),
            ),
            self::hasPrefix($authzId, AuthzIdType::Username) => new self(
                AuthzIdType::Username,
                substr($authzId, strlen(AuthzIdType::Username->value)),
            ),
            default => throw new InvalidArgumentException(sprintf(
                'The authorization identity "%s" must use the "dn:" or "u:" form.',
                $authzId,
            )),
        };
    }

    public static function anonymous(): self
    {
        return new self(AuthzIdType::Anonymous);
    }

    public static function fromDn(Dn $dn): self
    {
        return new self(
            AuthzIdType::Dn,
            $dn->toString(),
        );
    }

    public static function fromUsername(string $username): self
    {
        return new self(
            AuthzIdType::Username,
            $username,
        );
    }

    public function isType(AuthzIdType $type): bool
    {
        return $this->type === $type;
    }

    /**
     * The identity value without its form prefix (the DN string, or the username; empty when anonymous).
     */
    public function getValue(): string
    {
        return $this->value;
    }

    public function toString(): string
    {
        return $this->type->value . $this->value;
    }

    /**
     * ABNF literals such as the RFC 4513 5.2.1.8 prefixes match in any case (RFC 5234 2.3).
     */
    private static function hasPrefix(
        string $authzId,
        AuthzIdType $type,
    ): bool {
        return strncasecmp(
            $authzId,
            $type->value,
            strlen($type->value),
        ) === 0;
    }
}
