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

namespace FreeDSx\Ldap\Server\AccessControl\Withheld;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialAttributes;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Answers whether an attribute is withheld from an identity, for the filter and the result path alike.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class WithheldAttributePolicy
{
    public function __construct(
        private AccessControlInterface $accessControl,
        private ?Schema $schema = null,
    ) {}

    /**
     * Whether the schema marks the attribute confidential, whoever is asking.
     */
    public function isConfidential(string $attribute): bool
    {
        return $this->schema?->isConfidential($attribute) === true;
    }

    /**
     * Whether the schema marks the attribute confidential, and the token holds no grant over it.
     */
    public function isWithheldFromResult(
        string $attribute,
        TokenInterface $token,
    ): bool {
        if (!$this->isConfidential($attribute)) {
            return false;
        }
        $isNodeCredential = CredentialAttributes::areRestrictedFor($token) && CredentialAttributes::isCredential(
            $attribute,
            $this->schema,
        );

        // A read-only node receives credentials only through its sync, where its credential policy decides them.
        if ($isNodeCredential) {
            return true;
        }

        // Matched on the base type, so "userPassword;binary" cannot evade a rule naming userPassword.
        return !$this->accessControl->hasConfidentialAccess(
            $token,
            Attribute::normalizeName($attribute),
        );
    }

    /**
     * Whether the attribute is withheld from a filter.
     */
    public function isWithheldFromFilter(
        string $attribute,
        TokenInterface $token,
    ): bool {
        if ($this->isWithheldFromResult($attribute, $token)) {
            return true;
        }

        return !$this->accessControl->mayFilterOnAttribute(
            $token,
            Attribute::normalizeName($attribute),
        );
    }

    /**
     * The name of the rule that withholds an attribute from a filter, or null when it has none.
     */
    public function ruleWithholdingFromFilter(
        string $attribute,
        TokenInterface $token,
    ): ?string {
        $isConfidential = $this->isWithheldFromResult(
            $attribute,
            $token,
        );

        return $this->accessControl->ruleBehind(
            $isConfidential
                ? EntrylessRight::ReadConfidential
                : EntrylessRight::Filter,
            $token,
            Attribute::normalizeName($attribute),
        );
    }

    /**
     * Whether a filter on the attribute reads a withheld type, be it the attribute itself or one descending from it.
     */
    public function filterReadsWithheldType(
        string $attribute,
        TokenInterface $token,
    ): bool {
        // The list names the type itself first and is empty for a type nothing descends from.
        foreach ($this->schema?->typeAndSubtypePrimaryNames($attribute) ?: [$attribute] as $type) {
            if ($this->isWithheldFromFilter($type, $token)) {
                return true;
            }
        }

        return false;
    }
}
