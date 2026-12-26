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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function array_map;
use function array_unique;

final class CredentialPolicyTest extends TestCase
{
    private const NODE_DN = 'cn=site-a,cn=nodes,cn=shared';

    private Schema $schema;

    protected function setUp(): void
    {
        $this->schema = TestServerOptions::defaults()->getSchema();
    }

    public function test_each_policy_attribute_is_read_into_its_own_list(): void
    {
        $policy = $this->policyOf([
            NodeEntry::ATTRIBUTE_ALLOW_GROUP => ['cn=site,dc=foo,dc=bar'],
            NodeEntry::ATTRIBUTE_ALLOW_SUBTREE => ['ou=people,dc=foo,dc=bar'],
            NodeEntry::ATTRIBUTE_DENY_GROUP => ['cn=admins,dc=foo,dc=bar'],
            NodeEntry::ATTRIBUTE_DENY_SUBTREE => ['ou=contractors,dc=foo,dc=bar'],
        ]);

        self::assertSame(
            [
                ['cn=site,dc=foo,dc=bar'],
                ['ou=people,dc=foo,dc=bar'],
                ['cn=admins,dc=foo,dc=bar'],
                ['ou=contractors,dc=foo,dc=bar'],
                true,
                [],
            ],
            [
                $this->names($policy->allowGroups),
                $this->names($policy->allowSubtrees),
                $this->names($policy->denyGroups),
                $this->names($policy->denySubtrees),
                $policy->hasAllow,
                $policy->unusable,
            ],
        );
    }

    public function test_an_entry_without_a_policy_has_no_allow_value_and_is_usable(): void
    {
        $policy = $this->policyOf([]);

        self::assertFalse($policy->hasAllow);
        self::assertSame(
            [],
            $policy->unusable,
        );
    }

    public function test_values_are_spelled_by_primary_names(): void
    {
        $policy = $this->policyOf([NodeEntry::ATTRIBUTE_DENY_GROUP => ['commonName=admins,dc=foo,dc=bar']]);

        self::assertSame(
            ['cn=admins,dc=foo,dc=bar'],
            $this->names($policy->denyGroups),
        );
    }

    public function test_a_policy_attribute_named_by_its_oid_counts_as_the_attribute(): void
    {
        $policy = $this->policyOf(['1.3.6.1.4.1.66207.1.2.29' => ['cn=admins,dc=foo,dc=bar']]);

        self::assertSame(
            ['cn=admins,dc=foo,dc=bar'],
            $this->names($policy->denyGroups),
        );
        self::assertSame(
            [],
            $policy->unusable,
        );
    }

    public function test_a_policy_attribute_with_options_makes_the_policy_unusable(): void
    {
        $policy = $this->policyOf([NodeEntry::ATTRIBUTE_ALLOW_GROUP . ';x-site' => ['cn=site,dc=foo,dc=bar']]);

        self::assertSame(
            [NodeEntry::ATTRIBUTE_ALLOW_GROUP],
            $policy->unusable,
        );
    }

    public function test_a_policy_attribute_with_options_beside_its_exact_spelling_makes_the_policy_unusable(): void
    {
        $policy = $this->policyOf([
            NodeEntry::ATTRIBUTE_DENY_GROUP => ['cn=admins,dc=foo,dc=bar'],
            NodeEntry::ATTRIBUTE_DENY_GROUP . ';x-site' => ['cn=site,dc=foo,dc=bar'],
        ]);

        self::assertSame(
            [
                ['cn=admins,dc=foo,dc=bar'],
                [NodeEntry::ATTRIBUTE_DENY_GROUP],
            ],
            [
                $this->names($policy->denyGroups),
                $policy->unusable,
            ],
        );
    }

    public function test_an_allow_value_given_directly_counts_as_an_allow_value(): void
    {
        $policy = new CredentialPolicy(allowSubtrees: [new Dn('ou=people,dc=foo,dc=bar')]);

        self::assertTrue($policy->hasAllow);
    }

    public function test_a_subtype_of_a_policy_attribute_makes_the_policy_unusable(): void
    {
        $schema = (clone $this->schema)->addAttributeType(new AttributeType(
            '1.500.1',
            ['customDenyGroup'],
            superTypeOid: NodeEntry::ATTRIBUTE_DENY_GROUP,
        ));

        $policy = CredentialPolicy::fromEntry(
            Entry::fromArray(
                self::NODE_DN,
                ['customDenyGroup' => ['cn=admins,dc=foo,dc=bar']],
            ),
            $schema,
            new AttributeTypeSpelling($schema),
        );

        self::assertSame(
            [NodeEntry::ATTRIBUTE_DENY_GROUP],
            $policy->unusable,
        );
        self::assertSame(
            [],
            $policy->denyGroups,
        );
    }

    public function test_a_deny_value_that_is_not_a_dn_makes_the_policy_unusable(): void
    {
        $policy = $this->policyOf([NodeEntry::ATTRIBUTE_DENY_SUBTREE => ['not-a-dn']]);

        self::assertSame(
            [NodeEntry::ATTRIBUTE_DENY_SUBTREE],
            $policy->unusable,
        );
    }

    public function test_an_allow_value_that_is_not_a_dn_is_an_allow_value_admitting_nobody(): void
    {
        $policy = $this->policyOf([NodeEntry::ATTRIBUTE_ALLOW_GROUP => ['not-a-dn']]);

        self::assertTrue($policy->hasAllow);
        self::assertSame(
            [[], []],
            [$policy->allowGroups, $policy->unusable],
        );
    }

    public function test_the_digest_ignores_the_order_and_spelling_of_the_values(): void
    {
        self::assertSame(
            $this->policyOf([
                NodeEntry::ATTRIBUTE_DENY_GROUP => [
                    'cn=admins,dc=foo,dc=bar',
                    'cn=ops,dc=foo,dc=bar',
                ],
            ])->digest(),
            $this->policyOf([
                NodeEntry::ATTRIBUTE_DENY_GROUP => [
                    'CN=ops, DC=foo, DC=bar',
                    'cn=admins,dc=foo,dc=bar',
                ],
            ])->digest(),
        );
    }

    public function test_the_digest_tells_apart_what_a_policy_decides(): void
    {
        $digests = [
            $this->policyOf([])->digest(),
            $this->policyOf([NodeEntry::ATTRIBUTE_DENY_GROUP => ['cn=admins,dc=foo,dc=bar']])->digest(),
            $this->policyOf([NodeEntry::ATTRIBUTE_ALLOW_GROUP => ['cn=admins,dc=foo,dc=bar']])->digest(),
            $this->policyOf([NodeEntry::ATTRIBUTE_DENY_SUBTREE => ['cn=admins,dc=foo,dc=bar']])->digest(),
            $this->policyOf([NodeEntry::ATTRIBUTE_ALLOW_SUBTREE => ['cn=admins,dc=foo,dc=bar']])->digest(),
            $this->policyOf([NodeEntry::ATTRIBUTE_ALLOW_GROUP => ['not-a-dn']])->digest(),
            $this->policyOf([NodeEntry::ATTRIBUTE_DENY_GROUP => ['not-a-dn']])->digest(),
        ];

        self::assertSame(
            $digests,
            array_unique($digests),
        );
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    private function policyOf(array $attributes): CredentialPolicy
    {
        return CredentialPolicy::fromEntry(
            Entry::fromArray(
                self::NODE_DN,
                $attributes,
            ),
            $this->schema,
            new AttributeTypeSpelling($this->schema),
        );
    }

    /**
     * @param list<Dn> $entryDNs
     * @return list<string>
     */
    private function names(array $entryDNs): array
    {
        return array_map(
            static fn(Dn $dn): string => $dn->toString(),
            $entryDNs,
        );
    }
}
