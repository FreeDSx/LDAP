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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Schema;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\UidLinkSchema;

use function in_array;

final class LinkedAttributesTest extends TestCase
{
    private LinkedAttributes $subject;

    protected function setUp(): void
    {
        $this->subject = new LinkedAttributes(
            SchemaResource::Core->load()->merge(SchemaResource::PasswordPolicy->load()),
        );
    }

    public function test_the_core_schema_declares_the_dn_valued_group_attributes(): void
    {
        self::assertTrue($this->links('member'));
        self::assertTrue($this->links('uniqueMember'));
        self::assertTrue($this->links('owner'));
        self::assertTrue($this->links('seeAlso'));
    }

    public function test_a_pointer_that_would_break_on_rename_is_declared(): void
    {
        self::assertTrue($this->links('freeDSxPasswordPolicy'));
    }

    public function test_a_type_inheriting_its_syntax_from_a_supertype_is_declared(): void
    {
        self::assertTrue($this->links('roleOccupant'));
    }

    public function test_an_identity_that_need_not_exist_in_the_directory_is_not_declared(): void
    {
        self::assertFalse($this->links('creatorsName'));
        self::assertFalse($this->links('modifiersName'));
    }

    public function test_an_alias_target_which_may_dangle_is_not_declared(): void
    {
        self::assertFalse($this->links('aliasedObjectName'));
    }

    public function test_the_supertype_of_the_declared_types_is_not_itself_declared(): void
    {
        self::assertFalse($this->links('distinguishedName'));
    }

    public function test_an_option_bearing_form_is_stored_as_links_too(): void
    {
        self::assertTrue($this->links('member;lang-en'));
    }

    public function test_a_description_naming_a_range_is_not_stored_as_links(): void
    {
        self::assertFalse($this->links('member;lang-en;range=0-1'));
    }

    public function test_it_resolves_a_type_named_by_any_of_its_names(): void
    {
        self::assertSame(
            $this->links('MEMBER'),
            $this->links('member'),
        );
    }

    public function test_it_reports_the_declared_names_lowercased(): void
    {
        self::assertContains(
            'member',
            $this->subject->names(),
        );
        self::assertContains(
            'freedsxpasswordpolicy',
            $this->subject->names(),
        );
    }

    public function test_the_shipped_schema_requires_no_linked_attribute(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertNoneRequired();
    }

    /**
     * A removal takes every link naming the entry with it, which no object class requiring one could survive.
     */
    public function test_an_object_class_requiring_a_linked_attribute_is_refused(): void
    {
        $subject = new LinkedAttributes(
            SchemaResource::Core->load()->addObjectClass(new ObjectClass(
                '1.200',
                ['strictGroup'],
                must: ['member'],
            )),
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('strictGroup');

        $subject->assertNoneRequired();
    }

    public function test_the_holders_of_a_linked_type_are_the_structural_classes_allowing_it(): void
    {
        $holders = $this->subject->holderClassesOf('member') ?? [];

        self::assertSame(
            [true, false, false],
            [
                in_array(
                    'groupOfNames',
                    $holders,
                    true,
                ),
                in_array(
                    'groupOfUniqueNames',
                    $holders,
                    true,
                ),
                in_array(
                    'person',
                    $holders,
                    true,
                ),
            ],
        );
    }

    public function test_a_structural_subclass_of_a_holder_is_a_holder_too(): void
    {
        $subject = new LinkedAttributes(
            SchemaResource::Core->load()->addObjectClass(new ObjectClass(
                '1.201',
                ['team'],
                superClassOids: ['2.5.6.9'],
            )),
        );

        self::assertContains(
            'team',
            $subject->holderClassesOf('member') ?? [],
        );
    }

    public function test_an_unknown_type_has_no_holders(): void
    {
        self::assertSame(
            [],
            $this->subject->holderClassesOf('noSuchType'),
        );
    }

    public function test_the_core_schema_declares_the_group_membership_backlink(): void
    {
        self::assertTrue($this->subject->isBacklink(new Attribute('memberOf')));
        self::assertSame(
            'member',
            $this->subject->linkedBy('memberOf'),
        );
    }

    public function test_a_backlink_is_resolved_however_it_is_named(): void
    {
        self::assertSame(
            'member',
            $this->subject->linkedBy('MEMBEROF'),
        );
    }

    public function test_an_option_bearing_backlink_is_not_declared(): void
    {
        self::assertFalse($this->subject->isBacklink(new Attribute('memberOf;lang-en')));
    }

    public function test_a_linked_attribute_is_not_itself_a_backlink(): void
    {
        self::assertFalse($this->subject->isBacklink(new Attribute('member')));
        self::assertNull($this->subject->linkedBy('member'));
    }

    public function test_it_reports_the_backlink_reversing_each_linked_name(): void
    {
        self::assertSame(
            ['memberOf'],
            $this->subject->backlinks()->reversing('member'),
        );
        self::assertSame(
            ['member'],
            $this->subject->backlinks()->linkedNames(),
        );
    }

    public function test_a_request_matches_the_backlink_names_lowercased(): void
    {
        self::assertSame(
            ['memberof'],
            $this->subject->backlinks()->names(),
        );
        self::assertSame(
            ['memberOf'],
            $this->subject->backlinks()->only(['memberof'])->reversing('member'),
        );
    }

    public function test_a_selection_naming_a_backlink_selects_it_however_it_is_spelled(): void
    {
        self::assertSame(
            ['memberof'],
            $this->subject->backlinks()->selectedBy([
                new Attribute('cn'),
                new Attribute('MEMBEROF'),
            ]),
        );
    }

    public function test_every_operational_attribute_selects_every_backlink(): void
    {
        self::assertSame(
            ['memberof'],
            $this->subject->backlinks()->selectedBy([new Attribute(SearchRequest::ATTRIBUTES_ALL_OPERATIONAL)]),
        );
    }

    public function test_every_user_attribute_selects_no_backlink(): void
    {
        self::assertSame(
            [],
            $this->subject->backlinks()->selectedBy([new Attribute(SearchRequest::ATTRIBUTES_ALL_USER)]),
        );
    }

    public function test_a_schema_declaring_no_backlink_selects_none(): void
    {
        self::assertSame(
            [],
            (new LinkedAttributes(new Schema()))
                ->backlinks()
                ->selectedBy([new Attribute(SearchRequest::ATTRIBUTES_ALL_OPERATIONAL)]),
        );
    }

    public function test_a_linked_attribute_or_backlink_is_named_by_its_primary_name(): void
    {
        self::assertSame(
            'seeAlso',
            $this->subject->primaryName('SEEALSO'),
        );
        self::assertSame(
            'memberOf',
            $this->subject->primaryName('memberof'),
        );
    }

    public function test_a_description_keeps_its_options_after_the_primary_name(): void
    {
        self::assertSame(
            'seeAlso;lang-en',
            $this->subject->primaryName('seealso;lang-en'),
        );
    }

    public function test_an_entry_naming_its_links_as_the_schema_does_is_returned_as_is(): void
    {
        $entry = Entry::fromArray(
            'cn=foo,dc=example,dc=com',
            [
                'cn' => 'foo',
                'seeAlso' => 'cn=bar,dc=example,dc=com',
            ],
        );

        self::assertSame(
            $entry,
            $this->subject->withSchemaNames($entry),
        );
    }

    public function test_only_a_linked_attribute_spelled_otherwise_is_renamed_and_on_a_copy(): void
    {
        $entry = Entry::fromArray(
            'cn=foo,dc=example,dc=com',
            [
                'CN' => 'foo',
                'SEEALSO' => 'cn=bar,dc=example,dc=com',
            ],
        );

        self::assertSame(
            [
                ['CN', 'seeAlso'],
                ['CN', 'SEEALSO'],
            ],
            [
                self::namesOf($this->subject->withSchemaNames($entry)),
                self::namesOf($entry),
            ],
        );
    }

    public function test_both_ends_of_a_link_are_held_apart_from_the_entry(): void
    {
        self::assertTrue($this->subject->heldApart(new Attribute('member')));
        self::assertTrue($this->subject->heldApart(new Attribute('memberOf')));
        self::assertFalse($this->subject->heldApart(new Attribute('cn')));
    }

    public function test_held_apart_under_expands_a_supertype_to_its_linked_subtypes(): void
    {
        self::assertEqualsCanonicalizing(
            [
                'member',
                'seealso',
                'owner',
                'roleoccupant',
            ],
            $this->subject->heldApartUnder('distinguishedName'),
        );
    }

    public function test_held_apart_under_keeps_the_options_on_each_linked_subtype(): void
    {
        self::assertEqualsCanonicalizing(
            [
                'member;lang-en',
                'seealso;lang-en',
                'owner;lang-en',
                'roleoccupant;lang-en',
            ],
            $this->subject->heldApartUnder('distinguishedName;lang-en'),
        );
    }

    public function test_held_apart_under_names_the_options_lowercased_and_sorted(): void
    {
        self::assertSame(
            ['member;lang-en;x-foo'],
            $this->subject->heldApartUnder('Member;X-Foo;Lang-EN'),
        );
    }

    public function test_held_apart_under_leaves_out_an_option_bearing_backlink(): void
    {
        self::assertSame(
            [],
            $this->subject->heldApartUnder('memberOf;lang-en'),
        );
    }

    public function test_the_values_under_a_description_include_those_of_every_description_carrying_its_options(): void
    {
        $entry = new Entry(
            'cn=group,dc=example,dc=com',
            new Attribute(
                'member',
                'cn=a,dc=example,dc=com',
            ),
            new Attribute(
                'member;lang-en',
                'cn=b,dc=example,dc=com',
            ),
            new Attribute(
                'member;x-foo;lang-en',
                'cn=c,dc=example,dc=com',
            ),
            new Attribute(
                'member;lang-de',
                'cn=d,dc=example,dc=com',
            ),
            new Attribute(
                'cn',
                'group',
            ),
        );

        self::assertSame(
            [
                'cn=b,dc=example,dc=com',
                'cn=c,dc=example,dc=com',
            ],
            $this->subject->valuesUnder(
                $entry,
                'member;LANG-EN',
            ),
        );
        self::assertCount(
            4,
            $this->subject->valuesUnder(
                $entry,
                'member',
            ),
        );
    }

    public function test_held_apart_under_returns_a_plain_linked_or_backlink_attribute_and_empty_for_unlinked(): void
    {
        self::assertSame(
            ['member'],
            $this->subject->heldApartUnder('member'),
        );
        self::assertSame(
            ['memberof'],
            $this->subject->heldApartUnder('memberOf'),
        );
        self::assertSame(
            [],
            $this->subject->heldApartUnder('cn'),
        );
    }

    public function test_the_shipped_schema_derives_every_backlink_it_declares(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertBacklinksAreDerivable();
    }

    public function test_a_backlink_reversing_an_attribute_that_is_not_linked_is_refused(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('dangling');

        $this->derivableFor(
            'dangling',
            'cn',
            noUserModification: true,
        );
    }

    public function test_a_backlink_that_is_itself_linked_is_refused(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('bothWays');

        $this->derivableFor(
            'bothWays',
            'owner',
            noUserModification: true,
            linked: true,
        );
    }

    public function test_more_than_one_backlink_may_reverse_the_same_attribute(): void
    {
        $subject = new LinkedAttributes(
            SchemaResource::Core->load()->addAttributeType(new AttributeType(
                '1.400',
                ['isMemberOf'],
                noUserModification: true,
                extensions: [AttributeType::EXTENSION_LINKED_BY => ['member']],
            )),
        );
        $subject->assertBacklinksAreDerivable();

        self::assertEqualsCanonicalizing(
            ['memberOf', 'isMemberOf'],
            $subject->backlinks()->reversing('member'),
        );
        self::assertSame(
            ['member'],
            $subject->backlinks()->linkedNames(),
        );
    }

    public function test_a_backlink_is_read_under_one_of_its_names_only(): void
    {
        $subject = new LinkedAttributes(
            SchemaResource::Core->load()->addAttributeType(new AttributeType(
                '1.500',
                ['ownedBy', 'ownedByAlias'],
                noUserModification: true,
                extensions: [AttributeType::EXTENSION_LINKED_BY => ['owner']],
            )),
        );

        self::assertSame(
            ['ownedBy'],
            $subject->backlinks()->reversing('owner'),
        );
        // Either name still resolves, so a filter naming the alias is answered from the same rows.
        self::assertSame(
            'owner',
            $subject->backlinks()->linkedBy('ownedByAlias'),
        );
    }

    public function test_a_backlink_a_client_could_write_is_refused(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('writable');

        $this->derivableFor(
            'writable',
            'owner',
            noUserModification: false,
        );
    }

    public function test_a_backlink_reversing_an_attribute_whose_values_carry_a_uid_is_refused(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('carry a uid');

        (new LinkedAttributes(UidLinkSchema::load()->addAttributeType(new AttributeType(
            '1.600',
            ['uidLinkedBy'],
            noUserModification: true,
            extensions: [AttributeType::EXTENSION_LINKED_BY => [UidLinkSchema::ATTRIBUTE]],
        ))))->assertBacklinksAreDerivable();
    }

    public function test_a_linked_type_inheriting_the_name_and_optional_uid_syntax_carries_a_uid(): void
    {
        $subject = new LinkedAttributes(UidLinkSchema::load());

        self::assertSame(
            [true, false],
            [
                $subject->carriesUid(UidLinkSchema::ATTRIBUTE),
                $subject->carriesUid('member'),
            ],
        );
    }

    public function test_the_core_unique_member_carries_a_uid(): void
    {
        self::assertTrue($this->subject->carriesUid('uniqueMember'));
    }

    public function test_a_type_that_is_not_linked_carries_no_uid(): void
    {
        $subject = new LinkedAttributes(SchemaResource::Core->load()->addAttributeType(new AttributeType(
            '1.601',
            ['uidUnlinked'],
            equalityOid: '2.5.13.23',
            syntaxOid: SyntaxOid::OID_NAME_AND_OPTIONAL_UID,
        )));

        self::assertFalse($subject->carriesUid('uidUnlinked'));
    }

    public function test_a_schema_declaring_none_is_empty(): void
    {
        $subject = new LinkedAttributes(
            (new Schema())->addAttributeType(new AttributeType(
                '1.100',
                ['plain'],
            )),
        );

        self::assertTrue($subject->isEmpty());
        self::assertSame(
            [],
            $subject->names(),
        );
    }

    public function test_the_core_schema_is_not_empty(): void
    {
        self::assertFalse($this->subject->isEmpty());
    }

    public function test_held_apart_under_resolves_numeric_oids_for_linked_and_backlink_types(): void
    {
        self::assertSame(
            ['member'],
            $this->subject->heldApartUnder('2.5.4.31'),
        );
        self::assertSame(
            ['memberof'],
            $this->subject->heldApartUnder('1.2.840.113556.1.2.102'),
        );
        self::assertSame(
            [
                'member',
                'seealso',
                'owner',
                'roleoccupant',
            ],
            $this->subject->heldApartUnder('2.5.4.49'),
        );
    }

    public function test_held_apart_under_returns_primary_names_for_linked_and_backlink_aliases(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.41',
            names: [
                'customMember',
                'customMemberAlias',
            ],
            equalityOid: '2.5.13.1',
            syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
            extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.42',
            names: [
                'customMemberOf',
                'customMemberOfAlias',
            ],
            equalityOid: '2.5.13.1',
            syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
            noUserModification: true,
            extensions: [AttributeType::EXTENSION_LINKED_BY => ['customMember']],
        ));
        $subject = new LinkedAttributes($schema);

        self::assertSame(
            ['custommember'],
            $subject->heldApartUnder('customMemberAlias'),
        );
        self::assertSame(
            ['custommemberof'],
            $subject->heldApartUnder('customMemberOfAlias'),
        );
    }

    public function test_held_apart_under_handles_oid_only_linked_and_backlink_types(): void
    {
        $schema = SchemaResource::Core->load();
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.70',
            names: [],
            equalityOid: '2.5.13.1',
            syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
            superTypeOid: 'distinguishedName',
            extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
        ));
        $schema->addAttributeType(new AttributeType(
            oid: '1.3.6.1.4.1.99999.71',
            names: [],
            equalityOid: '2.5.13.1',
            syntaxOid: SyntaxOid::OID_DISTINGUISHED_NAME,
            superTypeOid: 'distinguishedName',
            noUserModification: true,
            extensions: [AttributeType::EXTENSION_LINKED_BY => ['member']],
        ));
        $subject = new LinkedAttributes($schema);

        self::assertSame(
            ['1.3.6.1.4.1.99999.70'],
            $subject->heldApartUnder('1.3.6.1.4.1.99999.70'),
        );
        self::assertSame(
            ['1.3.6.1.4.1.99999.71'],
            $subject->heldApartUnder('1.3.6.1.4.1.99999.71'),
        );
        self::assertContains(
            '1.3.6.1.4.1.99999.70',
            $subject->heldApartUnder('distinguishedName'),
        );
        self::assertContains(
            '1.3.6.1.4.1.99999.71',
            $subject->heldApartUnder('distinguishedName'),
        );
    }

    public function test_a_group_class_counts_the_member_attribute_it_allows_toward_back_links(): void
    {
        self::assertSame(
            [true, true],
            [
                $this->subject->isBacklinkedBy(
                    $this->holder('groupOfNames'),
                    'member',
                ),
                $this->subject->isBacklinkedBy(
                    $this->holder('groupOfUniqueNames'),
                    'uniqueMember',
                ),
            ],
        );
    }

    public function test_an_auxiliary_class_allowing_the_member_attribute_does_not_count_it_toward_back_links(): void
    {
        self::assertFalse($this->subject->isBacklinkedBy(
            $this->holder(
                'person',
                'extensibleObject',
            ),
            'member',
        ));
    }

    public function test_unrelated_structural_classes_count_no_member_attribute_toward_back_links(): void
    {
        self::assertFalse($this->subject->isBacklinkedBy(
            $this->holder(
                'person',
                'groupOfNames',
            ),
            'member',
        ));
    }

    public function test_an_operational_linked_attribute_counts_toward_back_links_whatever_its_holder_is(): void
    {
        self::assertTrue($this->subject->isBacklinkedBy(
            $this->holder('person'),
            'freeDSxPasswordPolicy',
        ));
    }

    public function test_a_structural_class_counts_the_member_attribute_its_superclass_allows_toward_back_links(): void
    {
        $subject = new LinkedAttributes(
            SchemaResource::Core->load()->addObjectClass(new ObjectClass(
                '1.300',
                ['team'],
                superClassOids: ['2.5.6.9'],
            )),
        );

        self::assertTrue($subject->isBacklinkedBy(
            $this->holder('team'),
            'member',
        ));
    }

    public function test_a_holder_without_a_known_structural_class_counts_only_operational_linked_attributes(): void
    {
        self::assertSame(
            [false, false, true],
            [
                $this->subject->isBacklinkedBy(
                    $this->holder(),
                    'member',
                ),
                $this->subject->isBacklinkedBy(
                    $this->holder('undefinedClass'),
                    'member',
                ),
                $this->subject->isBacklinkedBy(
                    $this->holder('undefinedClass'),
                    'freeDSxPasswordPolicy',
                ),
            ],
        );
    }

    private function holder(string ...$classes): Entry
    {
        return Entry::fromArray(
            'cn=holder,dc=example,dc=com',
            ['objectClass' => $classes],
        );
    }

    private function derivableFor(
        string $name,
        string $reverses,
        bool $noUserModification,
        bool $linked = false,
    ): void {
        $extensions = [AttributeType::EXTENSION_LINKED_BY => [$reverses]];

        if ($linked) {
            $extensions[AttributeType::EXTENSION_LINKED] = [AttributeType::EXTENSION_ENABLED_VALUE];
        }
        $subject = new LinkedAttributes(
            SchemaResource::Core->load()->addAttributeType(new AttributeType(
                '1.300',
                [$name],
                noUserModification: $noUserModification,
                extensions: $extensions,
            )),
        );

        $subject->assertBacklinksAreDerivable();
    }

    private function links(string $description): bool
    {
        return $this->subject->links(new Attribute($description));
    }

    /**
     * @return list<string>
     */
    private static function namesOf(Entry $entry): array
    {
        return array_map(
            static fn(Attribute $attribute): string => $attribute->getName(),
            array_values($entry->getAttributes()),
        );
    }
}
