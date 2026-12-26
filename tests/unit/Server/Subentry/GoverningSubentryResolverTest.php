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

namespace Tests\Unit\FreeDSx\Ldap\Server\Subentry;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Subentry\GoverningSubentryResolver;
use FreeDSx\Ldap\Server\Subentry\SubtreeSpecificationEvaluator;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_map;

final class GoverningSubentryResolverTest extends TestCase
{
    use ServerContainerTrait;

    private GoverningSubentryResolver $subject;

    protected function setUp(): void
    {
        $this->subject = $this->resolverOver(null);
    }

    public function test_a_name_that_names_no_entry_takes_the_subentries_of_the_nearest_point_above_it(): void
    {
        self::assertSame(
            ['cn=inner,ou=people,dc=example,dc=com'],
            $this->subentryDNs($this->subject->nearestForName(
                new Dn('cn=nobody,ou=people,dc=example,dc=com'),
                PasswordPolicyOid::NAME_PWD_POLICY,
            )),
        );
    }

    public function test_a_point_whose_subentries_do_not_cover_the_name_is_passed_over(): void
    {
        self::assertSame(
            ['cn=outer,dc=example,dc=com'],
            $this->subentryDNs($this->subject->nearestForName(
                new Dn('cn=nobody,ou=contractors,ou=people,dc=example,dc=com'),
                PasswordPolicyOid::NAME_PWD_POLICY,
            )),
        );
    }

    public function test_a_name_spelling_an_attribute_type_by_its_oid_takes_the_same_point(): void
    {
        self::assertSame(
            ['cn=inner,ou=people,dc=example,dc=com'],
            $this->subentryDNs($this->subject->nearestForName(
                new Dn('cn=nobody,2.5.4.11=people,dc=example,dc=com'),
                PasswordPolicyOid::NAME_PWD_POLICY,
            )),
        );
    }

    public function test_the_lookups_are_not_held_to_the_client_search_limits(): void
    {
        $options = $this->makeServerOptions();
        $options->getInitialSettings()->setSearchLimits(new SearchLimitSettings(maxSearchLookthrough: 1));
        $subject = $this->resolverOver($options);

        self::assertSame(
            [
                ['cn=inner,ou=people,dc=example,dc=com'],
                ['cn=inner,ou=people,dc=example,dc=com'],
            ],
            [
                $this->subentryDNs($subject->nearestForName(
                    new Dn('cn=nobody,ou=people,dc=example,dc=com'),
                    PasswordPolicyOid::NAME_PWD_POLICY,
                )),
                $this->subentryDNs($subject->nearest(
                    new Entry(new Dn('cn=somebody,ou=people,dc=example,dc=com')),
                    PasswordPolicyOid::NAME_PWD_POLICY,
                )),
            ],
        );
    }

    private function resolverOver(?ServerOptions $options): GoverningSubentryResolver
    {
        return new GoverningSubentryResolver(
            $this->backendFor(
                EntryFixture::inMemoryStorage(
                    $this->administrativePoint('dc=example,dc=com'),
                    $this->policySubentry(
                        'cn=outer,dc=example,dc=com',
                        '{ }',
                    ),
                    $this->administrativePoint('ou=people,dc=example,dc=com'),
                    $this->policySubentry(
                        'cn=inner,ou=people,dc=example,dc=com',
                        '{ specificExclusions { chopBefore:"ou=contractors" } }',
                    ),
                    Entry::fromArray(
                        'cn=other,ou=people,dc=example,dc=com',
                        [
                            'objectClass' => 'subentry',
                            'subtreeSpecification' => '{ }',
                        ],
                    ),
                ),
                $options,
            ),
            new SubtreeSpecificationEvaluator($this->fromContainer(FilterEvaluatorInterface::class)),
            $this->fromContainer(AttributeTypeSpelling::class),
        );
    }

    /**
     * @param list<Entry> $subentries
     *
     * @return list<string>
     */
    private function subentryDNs(array $subentries): array
    {
        return array_map(
            static fn(Entry $subentry): string => $subentry->getDn()->toString(),
            $subentries,
        );
    }

    private function administrativePoint(string $dn): Entry
    {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => 'organizationalUnit',
                'administrativeRole' => '2.5.23.4',
            ],
        );
    }

    private function policySubentry(
        string $dn,
        string $specification,
    ): Entry {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => [
                    'subentry',
                    PasswordPolicyOid::NAME_PWD_POLICY,
                ],
                'subtreeSpecification' => $specification,
                'pwdAttribute' => 'userPassword',
            ],
        );
    }
}
