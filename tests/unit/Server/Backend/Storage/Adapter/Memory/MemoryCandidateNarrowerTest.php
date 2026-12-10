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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryCandidateNarrower;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryDataset;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class MemoryCandidateNarrowerTest extends TestCase
{
    use ServerContainerTrait;

    private LinkedAttributes $linked;

    private MemoryEqualityKeys $equalityKeys;

    private MemoryCandidateNarrower $subject;

    protected function setUp(): void
    {
        $this->linked = $this->fromContainer(LinkedAttributes::class);
        $this->equalityKeys = $this->fromContainer(MemoryEqualityKeys::class);
        $this->subject = new MemoryCandidateNarrower(
            $this->fromContainer(ServerOptions::class)->getSchema(),
            $this->linked,
            $this->fromContainer(AttributeIndexForms::class),
        );
    }

    public function test_it_narrows_backlink_equality_in_ascending_entry_key_order(): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
                Entry::fromArray(
                    'cn=bob,dc=ex,dc=com',
                    ['cn' => ['bob']],
                ),
                Entry::fromArray(
                    'cn=admins,dc=ex,dc=com',
                    [
                        'cn' => ['admins'],
                        'member' => [
                            'cn=bob,dc=ex,dc=com',
                            'cn=dangling,dc=ex,dc=com',
                            'cn=alice,dc=ex,dc=com',
                        ],
                    ],
                ),
            ],
        );

        $result = $this->subject->narrow(
            Filters::equal(
                'memberOf',
                'cn=admins,dc=ex,dc=com',
            ),
            $dataset,
        );

        self::assertSame(
            [
                'cn=alice,dc=ex,dc=com',
                'cn=bob,dc=ex,dc=com',
            ],
            $result,
        );
    }

    public function test_it_returns_empty_list_when_named_backlink_owner_does_not_exist(): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
            ],
        );

        $result = $this->subject->narrow(
            Filters::equal(
                'memberOf',
                'cn=missing,dc=ex,dc=com',
            ),
            $dataset,
        );

        self::assertSame(
            [],
            $result,
        );
    }

    public function test_it_matches_backlink_owner_dn_regardless_of_case_and_whitespace(): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
                Entry::fromArray(
                    'cn=Admins,dc=ex,dc=com',
                    [
                        'cn' => ['Admins'],
                        'member' => ['cn=alice,dc=ex,dc=com'],
                    ],
                ),
            ],
        );

        $result = $this->subject->narrow(
            Filters::equal(
                'memberOf',
                'CN = admins , DC = ex , DC = com',
            ),
            $dataset,
        );

        self::assertSame(
            ['cn=alice,dc=ex,dc=com'],
            $result,
        );
    }

    public function test_it_intersects_multiple_backlink_equalities_in_an_and_filter(): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
                Entry::fromArray(
                    'cn=bob,dc=ex,dc=com',
                    ['cn' => ['bob']],
                ),
                Entry::fromArray(
                    'cn=admins,dc=ex,dc=com',
                    [
                        'cn' => ['admins'],
                        'member' => [
                            'cn=alice,dc=ex,dc=com',
                            'cn=bob,dc=ex,dc=com',
                        ],
                    ],
                ),
                Entry::fromArray(
                    'cn=staff,dc=ex,dc=com',
                    [
                        'cn' => ['staff'],
                        'member' => ['cn=bob,dc=ex,dc=com'],
                    ],
                ),
            ],
        );

        $result = $this->subject->narrow(
            Filters::and(
                Filters::equal(
                    'memberOf',
                    'cn=admins,dc=ex,dc=com',
                ),
                Filters::equal(
                    'memberOf',
                    'cn=staff,dc=ex,dc=com',
                ),
            ),
            $dataset,
        );

        self::assertSame(
            ['cn=bob,dc=ex,dc=com'],
            $result,
        );
    }

    public function test_it_short_circuits_and_filter_when_one_backlink_owner_is_missing(): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
                Entry::fromArray(
                    'cn=admins,dc=ex,dc=com',
                    [
                        'cn' => ['admins'],
                        'member' => ['cn=alice,dc=ex,dc=com'],
                    ],
                ),
            ],
        );

        $result = $this->subject->narrow(
            Filters::and(
                Filters::equal(
                    'memberOf',
                    'cn=admins,dc=ex,dc=com',
                ),
                Filters::equal(
                    'memberOf',
                    'cn=missing,dc=ex,dc=com',
                ),
            ),
            $dataset,
        );

        self::assertSame(
            [],
            $result,
        );
    }

    public function test_it_ignores_non_narrowable_clauses_in_an_and_filter(): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
                Entry::fromArray(
                    'cn=admins,dc=ex,dc=com',
                    [
                        'cn' => ['admins'],
                        'member' => ['cn=alice,dc=ex,dc=com'],
                    ],
                ),
            ],
        );

        $result = $this->subject->narrow(
            Filters::and(
                Filters::equal(
                    'cn',
                    'alice',
                ),
                Filters::equal(
                    'memberOf',
                    'cn=admins,dc=ex,dc=com',
                ),
            ),
            $dataset,
        );

        self::assertSame(
            ['cn=alice,dc=ex,dc=com'],
            $result,
        );
    }

    public function test_it_narrows_an_indexed_equality_to_every_spelling_of_the_value_in_key_order(): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=carol,dc=ex,dc=com',
                    ['cn' => ['carol'], 'uid' => ['BOB']],
                ),
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice'], 'uid' => ['alice']],
                ),
                Entry::fromArray(
                    'cn=bob,dc=ex,dc=com',
                    ['cn' => ['bob'], 'userid' => ['bob']],
                ),
                Entry::fromArray(
                    'cn=dave,dc=ex,dc=com',
                    ['cn' => ['dave'], 'uid;lang-en' => ['Bob']],
                ),
            ],
        );

        self::assertSame(
            [
                'cn=carol,dc=ex,dc=com',
                'cn=bob,dc=ex,dc=com',
                'cn=dave,dc=ex,dc=com',
            ],
            $this->subject->narrow(
                Filters::equal(
                    'uid',
                    'bob',
                ),
                $dataset,
            ),
        );
    }

    public function test_it_returns_empty_list_when_no_entry_holds_the_indexed_value(): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice'], 'uid' => ['alice']],
                ),
            ],
        );

        self::assertSame(
            [],
            $this->subject->narrow(
                Filters::equal(
                    'uid',
                    'nobody',
                ),
                $dataset,
            ),
        );
    }

    #[DataProvider('nonNarrowableFilters')]
    public function test_it_returns_null_for_non_narrowable_filters(FilterInterface $filter): void
    {
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
                Entry::fromArray(
                    'cn=admins,dc=ex,dc=com',
                    [
                        'cn' => ['admins'],
                        'member' => ['cn=alice,dc=ex,dc=com'],
                    ],
                ),
            ],
        );

        self::assertNull($this->subject->narrow(
            $filter,
            $dataset,
        ));
    }

    /**
     * @return array<string, array{FilterInterface}>
     */
    public static function nonNarrowableFilters(): array
    {
        return [
            'or filter' => [
                Filters::or(
                    Filters::equal(
                        'memberOf',
                        'cn=admins,dc=ex,dc=com',
                    ),
                    Filters::equal(
                        'cn',
                        'alice',
                    ),
                ),
            ],
            'not filter' => [
                Filters::not(Filters::equal(
                    'memberOf',
                    'cn=admins,dc=ex,dc=com',
                )),
            ],
            'present filter' => [
                Filters::present('memberOf'),
            ],
            'substring filter' => [
                Filters::startsWith(
                    'memberOf',
                    'cn=admins',
                ),
            ],
            'non-backlink equality' => [
                Filters::equal(
                    'cn',
                    'alice',
                ),
            ],
            'forward-linked equality' => [
                Filters::equal(
                    'member',
                    'cn=alice,dc=ex,dc=com',
                ),
            ],
            'option-bearing backlink' => [
                Filters::equal(
                    'memberOf;lang-en',
                    'cn=admins,dc=ex,dc=com',
                ),
            ],
            'option-bearing indexed attribute' => [
                Filters::equal(
                    'uid;lang-en',
                    'bob',
                ),
            ],
        ];
    }

    public function test_it_returns_null_when_backlink_attribute_has_subtypes(): void
    {
        $schema = SchemaResource::Core->load()->addAttributeType(new AttributeType(
            '1.500.1',
            ['customMemberOf'],
            noUserModification: true,
            superTypeOid: 'memberOf',
        ));
        $subject = $this->narrowerFor($schema);
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
            ],
        );

        self::assertNull($subject->narrow(
            Filters::equal(
                'memberOf',
                'cn=admins,dc=ex,dc=com',
            ),
            $dataset,
        ));
    }

    public function test_it_returns_null_when_backlink_attribute_does_not_use_dn_equality_rule(): void
    {
        $schema = SchemaResource::Core->load()->addAttributeType(new AttributeType(
            '1.500.2',
            ['textOwnedBy'],
            equalityOid: 'caseIgnoreMatch',
            noUserModification: true,
            extensions: [AttributeType::EXTENSION_LINKED_BY => ['owner']],
        ));
        $subject = $this->narrowerFor($schema);
        $dataset = $this->dataset(
            [
                Entry::fromArray(
                    'cn=alice,dc=ex,dc=com',
                    ['cn' => ['alice']],
                ),
            ],
        );

        self::assertNull($subject->narrow(
            Filters::equal(
                'textOwnedBy',
                'cn=admins,dc=ex,dc=com',
            ),
            $dataset,
        ));
    }

    private function narrowerFor(Schema $schema): MemoryCandidateNarrower
    {
        return new MemoryCandidateNarrower(
            $schema,
            new LinkedAttributes($schema),
            new AttributeIndexForms(
                $schema,
                new EqualityComparatorResolver($schema),
            ),
        );
    }

    /**
     * @param list<Entry> $entries
     */
    private function dataset(array $entries): MemoryDataset
    {
        $byDn = [];
        $keys = [];
        $links = new MemoryLinkIndex($this->linked);
        $equality = new MemoryEqualityIndex($this->equalityKeys);
        $nextKey = 1;

        foreach ($entries as $entry) {
            $withUuid = EntryFixture::withUuid($entry);
            $lcDn = $withUuid->getDn()->normalizedString();
            $byDn[$lcDn] = $withUuid;
            $keys[$lcDn] = $nextKey++;
            $links->indexOwner(
                $lcDn,
                $withUuid,
            );
            $equality->recordWrite(
                $lcDn,
                $withUuid,
                null,
            );
        }

        return new MemoryDataset(
            $byDn,
            $keys,
            [],
            $links,
            $equality,
        );
    }
}
