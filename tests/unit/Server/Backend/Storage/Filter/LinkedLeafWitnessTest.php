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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Filter;

use ArrayObject;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class LinkedLeafWitnessTest extends TestCase
{
    use ServerContainerTrait;

    private const ALICE = 'cn=alice,dc=example,dc=com';

    private const BOB = 'cn=bob,dc=example,dc=com';

    private const GROUP_A = 'cn=group-a,dc=example,dc=com';

    private const GROUP_C = 'cn=group-c,dc=example,dc=com';

    private LinkedLeafWitness $subject;

    protected function setUp(): void
    {
        $storage = $this->fromContainer(InMemoryStorage::class);
        $this->subject = new LinkedLeafWitness(
            $storage,
            $this->fromContainer(LinkedAttributes::class),
            $this->fromContainer(ServerOptions::class)->getSchema(),
        );

        foreach (EntryFixture::allWithUuid(
            $this->group(
                'a',
                self::ALICE,
            ),
            $this->group(
                'b',
                self::BOB,
            ),
            $this->group(
                'c',
                self::ALICE,
            ),
        ) as $group) {
            $storage->store($group);
        }
    }

    public function test_one_filter_witnesses_each_entry_with_only_the_values_that_entry_holds(): void
    {
        $filter = Filters::or(
            Filters::equal(
                'member',
                self::ALICE,
            ),
            Filters::equal(
                'member',
                self::BOB,
            ),
        );

        for ($pass = 0; $pass < 2; $pass++) {
            self::assertSame(
                [self::ALICE],
                $this->subject->witness(
                    $this->group('a'),
                    $filter,
                )->get('member')?->getValues(),
            );
            self::assertSame(
                [self::BOB],
                $this->subject->witness(
                    $this->group('b'),
                    $filter,
                )->get('member')?->getValues(),
            );
        }
    }

    public function test_a_filter_resolves_the_links_it_asserts_once_for_every_entry_it_witnesses(): void
    {
        /** @var ArrayObject<int, AskedLinks> $asked */
        $asked = new ArrayObject();
        $links = $this->createMock(LinkedValueLookupInterface::class);
        $links->method('heldLinkValues')
            ->willReturnCallback(static function (
                Dn $owner,
                string $attribute,
                AskedLinks $links,
            ) use ($asked): array {
                $asked->append($links);

                return [];
            });
        $witness = new LinkedLeafWitness(
            $links,
            $this->fromContainer(LinkedAttributes::class),
            $this->fromContainer(ServerOptions::class)->getSchema(),
        );
        $filter = Filters::equal(
            'member',
            self::ALICE,
        );

        foreach (['a', 'b', 'c'] as $name) {
            $witness->witness(
                $this->group($name),
                $filter,
            );
        }

        self::assertSame(
            [$asked[0], $asked[0], $asked[0]],
            $asked->getArrayCopy(),
        );
    }

    public function test_a_filter_naming_no_linked_attribute_leaves_the_entry_untouched(): void
    {
        $entry = $this->group('a');

        self::assertSame(
            $entry,
            $this->subject->witness(
                $entry,
                Filters::equal(
                    'cn',
                    'group-a',
                ),
            ),
        );
    }

    #[DataProvider('equalityRuleProvider')]
    public function test_an_extensible_match_by_equality_witnesses_the_value_it_asserts(?string $rule): void
    {
        self::assertSame(
            [self::GROUP_C],
            $this->subject->witness(
                $this->person(),
                Filters::extensible(
                    'memberOf',
                    self::GROUP_C,
                    $rule,
                ),
            )->get('memberOf')?->getValues(),
        );
    }

    #[DataProvider('everyValueFilterProvider')]
    public function test_a_leaf_any_value_may_answer_is_handed_every_value_the_entry_holds(FilterInterface $filter): void
    {
        self::assertSame(
            [self::GROUP_A, self::GROUP_C],
            $this->subject->witness(
                $this->person(),
                $filter,
            )->get('memberOf')?->getValues(),
        );
    }

    public function test_an_extensible_match_by_an_unrecognized_rule_is_not_handed_every_value(): void
    {
        self::assertSame(
            [self::GROUP_A],
            $this->subject->witness(
                $this->person(),
                Filters::extensible(
                    'memberOf',
                    self::GROUP_C,
                    '1.2.3.4.5',
                ),
            )->get('memberOf')?->getValues(),
        );
    }

    public function test_an_entry_showing_the_attribute_whole_is_not_handed_more_values(): void
    {
        self::assertSame(
            [self::GROUP_C],
            $this->subject->witness(
                $this->person(new Attribute(
                    'memberOf',
                    self::GROUP_C,
                )),
                Filters::greaterThanOrEqual(
                    'memberOf',
                    self::GROUP_C,
                ),
            )->get('memberOf')?->getValues(),
        );
    }

    public function test_an_entry_showing_a_range_of_the_attribute_is_handed_every_value(): void
    {
        self::assertSame(
            [self::GROUP_A, self::GROUP_C],
            $this->subject->witness(
                $this->person(new Attribute(
                    'memberOf;range=0-0',
                    self::GROUP_A,
                )),
                Filters::greaterThanOrEqual(
                    'memberOf',
                    self::GROUP_C,
                ),
            )->get(
                'memberOf',
                true,
            )?->getValues(),
        );
    }

    public function test_an_assertion_on_distinguished_name_witnesses_linked_subtypes(): void
    {
        self::assertSame(
            [self::ALICE],
            $this->subject->witness(
                $this->group('a'),
                Filters::equal(
                    'distinguishedName',
                    self::ALICE,
                ),
            )->get('member')?->getValues(),
        );
    }

    public function test_withholding_a_linked_subtype_skips_witnessing_it_under_distinguished_name(): void
    {
        self::assertNull($this->subject->witness(
            $this->group('a'),
            Filters::equal(
                'distinguishedName',
                self::ALICE,
            ),
            ['member' => true],
        )->get('member'));
    }

    public function test_an_option_bearing_distinguished_name_assertion_does_not_witness_untagged_links(): void
    {
        self::assertNull($this->subject->witness(
            $this->group('a'),
            Filters::equal(
                'distinguishedName;lang-en',
                self::ALICE,
            ),
        )->get('member'));
    }

    public function test_an_option_bearing_assertion_witnesses_the_values_of_a_description_carrying_its_options(): void
    {
        $this->storeTaggedGroup();

        self::assertSame(
            [self::BOB],
            $this->subject->witness(
                $this->group('tagged'),
                Filters::equal(
                    'member;lang-en',
                    self::BOB,
                ),
            )->get(
                'member;lang-en',
                true,
            )?->getValues(),
        );
        self::assertNotContains(
            self::ALICE,
            $this->subject->witness(
                $this->group('tagged'),
                Filters::equal(
                    'member;lang-en',
                    self::ALICE,
                ),
            )->get(
                'member;lang-en',
                true,
            )?->getValues() ?? [],
        );
    }

    public function test_an_option_bearing_assertion_is_witnessed_with_only_the_value_it_asks_for(): void
    {
        $group = $this->group('several');
        $group->add(new Attribute(
            'member;lang-en;x-foo',
            self::ALICE,
            self::BOB,
        ));
        $this->fromContainer(InMemoryStorage::class)->store(EntryFixture::withUuid($group));

        self::assertSame(
            [self::BOB],
            $this->subject->witness(
                $this->group('several'),
                Filters::equal(
                    'member;lang-en',
                    self::BOB,
                ),
            )->get(
                'member;lang-en',
                true,
            )?->getValues(),
        );
    }

    public function test_withholding_a_type_skips_witnessing_its_tagged_descriptions(): void
    {
        $this->storeTaggedGroup();

        self::assertNull($this->subject->witness(
            $this->group('tagged'),
            Filters::equal(
                'member;lang-en',
                self::BOB,
            ),
            ['member' => true],
        )->get('member'));
    }

    public function test_an_entry_showing_a_range_of_a_tagged_description_is_handed_every_value(): void
    {
        $this->storeTaggedGroup();
        $shown = $this->group(
            'tagged',
            self::ALICE,
        );
        $shown->add(new Attribute(
            'member;lang-en;range=0-0',
            self::BOB,
        ));

        self::assertContains(
            self::BOB,
            $this->subject->witness(
                $shown,
                Filters::greaterThanOrEqual(
                    'member',
                    self::ALICE,
                ),
            )->get(
                'member',
                true,
            )?->getValues() ?? [],
        );
    }

    #[DataProvider('mismatchedSupertypeFilterProvider')]
    public function test_a_supertype_with_a_different_equality_rule_witnesses_every_linked_value(
        FilterInterface $filter,
    ): void {
        $options = TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(
                new AttributeType(
                    oid: '1.3.6.1.4.1.99999.51',
                    names: ['phoneRef'],
                    equalityOid: MatchingRuleOid::OID_TELEPHONE_NUMBER_MATCH,
                    substringOid: MatchingRuleOid::OID_TELEPHONE_NUMBER_SUBSTRINGS_MATCH,
                    syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                ),
                new AttributeType(
                    oid: '1.3.6.1.4.1.99999.52',
                    names: ['phoneLink'],
                    equalityOid: MatchingRuleOid::OID_DISTINGUISHED_NAME_MATCH,
                    syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
                    superTypeOid: 'phoneRef',
                    extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
                ),
            ),
        );
        $first = 'cn=000,dc=example,dc=com';
        $second = 'cn=123-456,dc=example,dc=com';
        $groupDn = 'cn=ref-group,dc=example,dc=com';
        $storage = EntryFixture::inMemoryStorageOn(
            $options,
            Entry::fromArray(
                $first,
                ['cn' => '000'],
            ),
            Entry::fromArray(
                $second,
                ['cn' => '123-456'],
            ),
            Entry::fromArray(
                $groupDn,
                [
                    'cn' => 'ref-group',
                    'phoneLink' => [
                        $first,
                        $second,
                    ],
                ],
            ),
        );
        $subject = $this->containerFor(
            $storage,
            $options,
        )->get(LinkedLeafWitness::class);
        $ranged = new Entry(
            new Dn($groupDn),
            new Attribute(
                'cn',
                'ref-group',
            ),
            new Attribute(
                'phoneLink;range=0-0',
                $first,
            ),
        );
        $witnessed = $subject->witness(
            $ranged,
            $filter,
        );

        self::assertSame(
            [
                $first,
                $second,
            ],
            $witnessed->get(
                'phoneLink',
                true,
            )?->getValues(),
        );
    }

    public function test_a_non_dn_equality_linked_attribute_loads_stored_values_instead_of_asserted_spelling(): void
    {
        $options = TestServerOptions::unvalidated(
            SchemaResource::Core,
            FixedSchemaSource::withAttributeTypes(
                new AttributeType(
                    oid: '1.3.6.1.4.1.99999.53',
                    names: ['exactRef'],
                    equalityOid: MatchingRuleOid::OID_CASE_EXACT_MATCH,
                    syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                ),
                new AttributeType(
                    oid: '1.3.6.1.4.1.99999.54',
                    names: ['exactLink'],
                    syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
                    superTypeOid: 'exactRef',
                    extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
                ),
            ),
        );
        $targetDn = 'cn=Target,dc=example,dc=com';
        $holderDn = 'cn=Holder,dc=example,dc=com';
        $storage = EntryFixture::inMemoryStorageOn(
            $options,
            Entry::fromArray(
                $targetDn,
                ['cn' => 'Target'],
            ),
            Entry::fromArray(
                $holderDn,
                [
                    'cn' => 'Holder',
                    'exactLink' => $targetDn,
                ],
            ),
        );
        $subject = $this->containerFor(
            $storage,
            $options,
        )->get(LinkedLeafWitness::class);
        $bare = new Entry(
            new Dn($holderDn),
            new Attribute(
                'cn',
                'Holder',
            ),
        );
        $witnessed = $subject->witness(
            $bare,
            Filters::equal(
                'exactRef',
                'cn=target,dc=example,dc=com',
            ),
        );

        self::assertSame(
            [$targetDn],
            $witnessed->get('exactLink')?->getValues(),
        );
    }

    public function test_named_distinguished_name_equality_rule_uses_targeted_link_lookup(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.55',
            names: ['teamMember'],
            equalityOid: 'distinguishedNameMatch',
            syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
            extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));
        $calls = new ArrayObject();
        $lookup = new class ($calls) implements LinkedValueLookupInterface {
            /**
             * @param ArrayObject<int, string> $calls
             */
            public function __construct(private readonly ArrayObject $calls) {}

            public function heldLinkValues(
                Dn $entryDn,
                string $attribute,
                AskedLinks $asked,
            ): array {
                $this->calls[] = "held:$attribute";

                return ['cn=alice,dc=example,dc=com'];
            }

            public function anyLinkValue(
                Dn $entryDn,
                string $attribute,
            ): ?string {
                $this->calls[] = "any:$attribute";

                return null;
            }

            public function linkValues(
                Dn $entryDn,
                string $attribute,
            ): array {
                $this->calls[] = "all:$attribute";

                return [];
            }
        };
        $subject = new LinkedLeafWitness(
            $lookup,
            new LinkedAttributes($schema),
            $schema,
        );
        $subject->witness(
            $this->group('a'),
            Filters::equal(
                'teamMember',
                self::ALICE,
            ),
        );

        self::assertSame(
            ['held:teammember'],
            $calls->getArrayCopy(),
        );
    }

    /**
     * @return Generator<string, array{FilterInterface}>
     */
    public static function mismatchedSupertypeFilterProvider(): Generator
    {
        yield 'equality on supertype' => [Filters::equal(
            'phoneRef',
            'cn=123456,dc=example,dc=com',
        )];
        yield 'extensible match without rule on supertype' => [Filters::extensible(
            'phoneRef',
            'cn=123456,dc=example,dc=com',
            null,
        )];
        yield 'substring on supertype' => [Filters::contains(
            'phoneRef',
            '123456',
        )];
    }

    /**
     * @return Generator<string, array{?string}>
     */
    public static function equalityRuleProvider(): Generator
    {
        yield 'no rule' => [null];
        yield 'the equality rule by name' => ['distinguishedNameMatch'];
        yield 'the equality rule by OID' => ['2.5.13.1'];
    }

    /**
     * @return Generator<string, array{FilterInterface}>
     */
    public static function everyValueFilterProvider(): Generator
    {
        yield 'an extensible match by another rule' => [Filters::extensible(
            'memberOf',
            self::GROUP_C,
            'caseIgnoreMatch',
        )];
        yield 'an extensible match by another rule by OID' => [Filters::extensible(
            'memberOf',
            self::GROUP_C,
            '2.5.13.2',
        )];
        yield 'a greater-or-equal' => [Filters::greaterThanOrEqual(
            'memberOf',
            self::GROUP_C,
        )];
        yield 'a less-or-equal' => [Filters::lessThanOrEqual(
            'memberOf',
            self::GROUP_A,
        )];
        yield 'a negated extensible match by another rule' => [Filters::not(Filters::extensible(
            'memberOf',
            self::GROUP_C,
            'caseIgnoreMatch',
        ))];
        yield 'one beside an equality on the same attribute' => [Filters::and(
            Filters::equal(
                'memberOf',
                self::GROUP_C,
            ),
            Filters::extensible(
                'memberOf',
                self::GROUP_C,
                'caseIgnoreMatch',
            ),
        )];
    }

    private function storeTaggedGroup(): void
    {
        $group = $this->group(
            'tagged',
            self::ALICE,
        );
        $group->add(new Attribute(
            'member;lang-en;x-foo',
            self::BOB,
        ));

        $this->fromContainer(InMemoryStorage::class)->store(EntryFixture::withUuid($group));
    }

    private function person(Attribute ...$attributes): Entry
    {
        return new Entry(
            new Dn(self::ALICE),
            new Attribute(
                'cn',
                'alice',
            ),
            ...$attributes,
        );
    }

    private function group(
        string $name,
        string ...$members,
    ): Entry {
        $group = new Entry(
            new Dn("cn=group-{$name},dc=example,dc=com"),
            new Attribute(
                'objectClass',
                'groupOfNames',
            ),
            new Attribute(
                'cn',
                "group-{$name}",
            ),
        );

        if ($members !== []) {
            $group->set(
                'member',
                ...$members,
            );
        }

        return $group;
    }
}
