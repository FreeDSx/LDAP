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

namespace FreeDSx\Ldap\Server\PasswordPolicy;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Generator;

use function sprintf;
use function strtolower;

/**
 * Answers pwdPolicySubentry, the policy in effect for an entry (draft-behera-ldap-password-policy §5.3.8).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EffectivePolicyAttribute
{
    use DerivedAttributeTrait;

    public function __construct(
        private ReadBackendInterface $backend,
        private PasswordPolicyResolver $resolver,
        private AccessControlInterface $accessControl,
    ) {}

    /**
     * The entries a search returns, each carrying its policy when the request names the attribute.
     *
     * @param iterable<Entry> $entries
     * @return iterable<Entry>
     */
    public function addTo(
        iterable $entries,
        SearchRequest $request,
        TokenInterface $token,
    ): iterable {
        // RFC 3673 §2: "+" may leave out an attribute as costly to find as this one.
        if (!self::isNamedIn($request)) {
            return $entries;
        }

        return $this->withPolicies(
            $entries,
            $request->getAttributesOnly(),
            $token,
        );
    }

    /**
     * Whether a compare is on this attribute, which no stored value can answer.
     */
    public function answers(EqualityFilter $filter): bool
    {
        return self::describesPolicyInEffect($filter->getAttribute());
    }

    /**
     * Whether the policy in effect for the stored entry is the asserted one, as far as the identity may read it.
     *
     * @throws OperationException
     */
    public function matches(
        Entry $stored,
        EqualityFilter $filter,
        TokenInterface $token,
    ): bool {
        if (!self::isUntaggedPolicyInEffect($filter->getAttribute())) {
            return false;
        }
        if (!$this->isReadable($stored->getDn(), $token)) {
            return false;
        }
        if (!Dn::isValid($filter->getValue())) {
            throw new OperationException(
                sprintf(
                    'The assertion value is not valid for attribute "%s".',
                    PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
                ),
                ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            );
        }

        return $this->resolver
            ->governingDn($stored)
            ?->equals(new Dn($filter->getValue())) === true;
    }

    /**
     * @param iterable<Entry> $entries
     * @return Generator<Entry>
     *
     * @throws OperationException
     */
    private function withPolicies(
        iterable $entries,
        bool $typesOnly,
        TokenInterface $token,
    ): Generator {
        foreach ($entries as $entry) {
            if (!$this->isReadable($entry->getDn(), $token)) {
                yield $entry;

                continue;
            }

            yield $this->withPolicy(
                $entry,
                $typesOnly,
            );
        }
    }

    /**
     * @throws OperationException
     */
    private function withPolicy(
        Entry $entry,
        bool $typesOnly,
    ): Entry {
        // The entry returned holds only what was asked for, and the policy is decided by more than that.
        $stored = $this->backend->get(
            $entry->getDn(),
            new EntryProjection([
                strtolower(AttributeTypeOid::NAME_OBJECT_CLASS),
                strtolower(AttributeTypeOid::NAME_ADMINISTRATIVE_ROLE),
                strtolower(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY),
            ]),
        );
        $policy = $stored === null
            ? null
            : $this->resolver->governingDn($stored);

        if ($policy === null) {
            return $entry;
        }

        return Entry::raw(
            $entry->getDn(),
            [
                ...$entry->getAttributes(),
                new Attribute(
                    PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
                    ...($typesOnly ? [] : [$policy->toString()]),
                ),
            ],
        );
    }

    private function isReadable(
        Dn $dn,
        TokenInterface $token,
    ): bool {
        return $this->accessControl
            ->readScope($token)
            ->isReadableOn(
                strtolower(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY),
                $dn,
            );
    }

    private static function isNamedIn(SearchRequest $request): bool
    {
        foreach ($request->getAttributes() as $attribute) {
            if (self::isUntaggedPolicyInEffect($attribute->getDescription())) {
                return true;
            }
        }

        return false;
    }

    /**
     * An attribute option names a separate attribute, which holds nothing here.
     */
    private static function isUntaggedPolicyInEffect(string $description): bool
    {
        return self::describesPolicyInEffect($description)
            && !(new Attribute($description))->hasOptions();
    }
}
