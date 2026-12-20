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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Definition\ObjectClassType;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Write\OperationalAttributeGenerator;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\SystemToken;
use PHPUnit\Framework\TestCase;

final class OperationalAttributeGeneratorTest extends TestCase
{
    private OperationalAttributeGenerator $subject;

    private Entry $entry;

    protected function setUp(): void
    {
        $this->subject = new OperationalAttributeGenerator();
        $this->entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
        );
    }

    public function test_apply_for_add_sets_create_timestamp(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        $attr = $this->entry->get('createTimestamp');

        self::assertNotNull($attr);
        self::assertMatchesRegularExpression(
            '/^\d{14}Z$/',
            $attr->getValues()[0] ?? '',
        );
    }

    public function test_apply_for_add_sets_modify_timestamp_equal_to_create_timestamp(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        $create = $this->entry->get('createTimestamp')?->getValues()[0];
        $modify = $this->entry->get('modifyTimestamp')?->getValues()[0];

        self::assertSame($create, $modify);
    }

    public function test_apply_for_add_sets_creators_name_to_bound_dn(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->boundContext('cn=Admin,dc=example,dc=com'),
        );

        self::assertSame(
            'cn=Admin,dc=example,dc=com',
            $this->entry->get('creatorsName')?->getValues()[0],
        );
    }

    public function test_apply_for_add_sets_creators_name_to_empty_string_for_anonymous(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            '',
            $this->entry->get('creatorsName')?->getValues()[0],
        );
    }

    public function test_apply_for_add_sets_modifiers_name_to_bound_dn(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->boundContext('cn=Admin,dc=example,dc=com'),
        );

        self::assertSame(
            'cn=Admin,dc=example,dc=com',
            $this->entry->get('modifiersName')?->getValues()[0],
        );
    }

    public function test_apply_for_add_sets_entry_uuid(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        $uuid = $this->entry->get('entryUUID')?->getValues()[0] ?? '';

        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $uuid,
        );
    }

    public function test_apply_for_add_without_schema_does_not_set_structural_object_class(): void
    {
        $entryWithOc = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
            new Attribute('objectClass', 'top', 'person'),
        );

        $this->subject->applyForAdd(
            $entryWithOc,
            $this->anonymousContext(),
        );

        self::assertNull($entryWithOc->get('structuralObjectClass'));
    }

    public function test_apply_for_add_with_schema_sets_most_specific_structural_object_class(): void
    {
        $top = new ObjectClass(
            oid: '2.5.6.0',
            names: ['top'],
            type: ObjectClassType::AbstractClass,
        );
        $person = new ObjectClass(
            oid: '2.5.6.6',
            names: ['person'],
            superClassOids: ['2.5.6.0'],
        );
        $inetOrgPerson = new ObjectClass(
            oid: '2.16.840.1.113730.3.2.2',
            names: ['inetOrgPerson'],
            superClassOids: ['2.5.6.6'],
        );

        $schema = (new Schema())
            ->addObjectClass($top)
            ->addObjectClass($person)
            ->addObjectClass($inetOrgPerson);

        $subject = new OperationalAttributeGenerator($schema);

        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
            new Attribute('objectClass', 'top', 'person', 'inetOrgPerson'),
        );

        $subject->applyForAdd(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            'inetOrgPerson',
            $entry->get('structuralObjectClass')?->getValues()[0],
        );
    }

    public function test_apply_for_add_supplies_the_superclasses_of_the_named_classes(): void
    {
        $entry = $this->personEntry('inetOrgPerson');

        $this->classAwareGenerator()->applyForAdd(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            ['inetOrgPerson', 'person', 'top'],
            $entry->get('objectClass')?->getValues(),
        );
    }

    public function test_apply_for_add_supplies_superclasses_without_stamping_the_structural_class_when_told_not_to(): void
    {
        $entry = $this->personEntry('inetOrgPerson');

        $this->classAwareGenerator(false)->applyForAdd(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            [
                ['inetOrgPerson', 'person', 'top'],
                false,
            ],
            [
                $entry->get('objectClass')?->getValues(),
                $entry->has('structuralObjectClass'),
            ],
        );
    }

    public function test_apply_for_add_supplies_a_superclass_the_schema_names_only_by_its_oid(): void
    {
        $entry = $this->personEntry('childClass');
        $subject = new OperationalAttributeGenerator((new Schema())
            ->addObjectClass(new ObjectClass(
                oid: '2.5.6.0',
                names: ['top'],
                type: ObjectClassType::AbstractClass,
            ))
            ->addObjectClass(new ObjectClass(
                oid: '1.2.3.4.5',
                names: [],
                superClassOids: ['2.5.6.0'],
                type: ObjectClassType::AuxiliaryClass,
            ))
            ->addObjectClass(new ObjectClass(
                oid: '1.2.3.4.6',
                names: ['childClass'],
                superClassOids: ['1.2.3.4.5'],
                type: ObjectClassType::AuxiliaryClass,
            )));

        $subject->applyForAdd(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            ['childClass', '1.2.3.4.5', 'top'],
            $entry->get('objectClass')?->getValues(),
        );
    }

    public function test_apply_for_add_keeps_a_superclass_the_entry_already_named(): void
    {
        $entry = $this->personEntry('top', 'inetOrgPerson');

        $this->classAwareGenerator()->applyForAdd(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            ['top', 'inetOrgPerson', 'person'],
            $entry->get('objectClass')?->getValues(),
        );
    }

    public function test_apply_for_add_leaves_a_class_the_schema_does_not_define(): void
    {
        $entry = $this->personEntry('x-undefined');

        $this->classAwareGenerator()->applyForAdd(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            ['x-undefined'],
            $entry->get('objectClass')?->getValues(),
        );
    }

    public function test_apply_for_modify_supplies_a_superclass_a_changed_class_implies(): void
    {
        $entry = $this->personEntry('inetOrgPerson');

        $this->classAwareGenerator()->applyForModify(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            ['inetOrgPerson', 'person', 'top'],
            $entry->get('objectClass')?->getValues(),
        );
    }

    public function test_apply_for_modify_restamps_the_structural_class_of_a_replaced_class_set(): void
    {
        $entry = $this->personEntry('person');
        $entry->set(
            'structuralObjectClass',
            'inetOrgPerson',
        );

        $this->classAwareGenerator()->applyForModify(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            ['person'],
            $entry->get('structuralObjectClass')?->getValues(),
        );
    }

    public function test_apply_for_modify_restamps_a_more_specific_class_added_beside_the_recorded_one(): void
    {
        $entry = $this->personEntry('person', 'inetOrgPerson');
        $entry->set(
            'structuralObjectClass',
            'person',
        );

        $this->classAwareGenerator()->applyForModify(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            ['inetOrgPerson'],
            $entry->get('structuralObjectClass')?->getValues(),
        );
    }

    public function test_apply_for_modify_keeps_the_recorded_structural_class_when_none_remains(): void
    {
        $entry = $this->personEntry('top');
        $entry->set(
            'structuralObjectClass',
            'person',
        );

        $this->classAwareGenerator()->applyForModify(
            $entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            ['person'],
            $entry->get('structuralObjectClass')?->getValues(),
        );
    }

    public function test_apply_for_add_keeps_the_operational_attributes_the_entry_supplies(): void
    {
        $this->entry->set('createTimestamp', '20200101000000Z');
        $this->entry->set('modifyTimestamp', '20200102000000Z');
        $this->entry->set('creatorsName', 'cn=Jane,dc=example,dc=com');
        $this->entry->set('modifiersName', 'cn=Joe,dc=example,dc=com');
        $this->entry->set('entryUUID', '597ae2f6-16a6-1027-98f4-d28b5365dc14');

        $this->subject->applyForAdd(
            $this->entry,
            $this->boundContext('cn=admin,dc=example,dc=com'),
        );

        self::assertSame(
            [
                '20200101000000Z',
                '20200102000000Z',
                'cn=Jane,dc=example,dc=com',
                'cn=Joe,dc=example,dc=com',
                '597ae2f6-16a6-1027-98f4-d28b5365dc14',
            ],
            [
                $this->entry->get('createTimestamp')?->firstValue(),
                $this->entry->get('modifyTimestamp')?->firstValue(),
                $this->entry->get('creatorsName')?->firstValue(),
                $this->entry->get('modifiersName')?->firstValue(),
                $this->entry->get('entryUUID')?->firstValue(),
            ],
        );
    }

    public function test_apply_for_add_refuses_a_supplied_create_timestamp_in_the_future(): void
    {
        $this->entry->set('createTimestamp', '20990101000000Z');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );
    }

    public function test_apply_for_add_refuses_a_supplied_modify_timestamp_before_creation(): void
    {
        $this->entry->set('createTimestamp', '20200102000000Z');
        $this->entry->set('modifyTimestamp', '20200101000000Z');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );
    }

    public function test_apply_for_modify_keeps_the_modify_bookkeeping_the_changes_supply(): void
    {
        $this->entry->set('createTimestamp', '20200101000000Z');
        $this->entry->set('modifyTimestamp', '20200102000000Z');
        $this->entry->set('modifiersName', 'cn=Joe,dc=example,dc=com');

        $this->subject->applyForModify(
            $this->entry,
            $this->boundContext('cn=admin,dc=example,dc=com'),
            [
                Change::replace('modifyTimestamp', '20200102000000Z'),
                Change::replace('modifiersName', 'cn=Joe,dc=example,dc=com'),
            ],
        );

        self::assertSame(
            ['20200102000000Z', 'cn=Joe,dc=example,dc=com'],
            [
                $this->entry->get('modifyTimestamp')?->firstValue(),
                $this->entry->get('modifiersName')?->firstValue(),
            ],
        );
    }

    public function test_apply_for_modify_restamps_the_modify_bookkeeping_the_changes_remove(): void
    {
        $this->subject->applyForModify(
            $this->entry,
            $this->boundContext('cn=admin,dc=example,dc=com'),
            [
                Change::delete('modifyTimestamp'),
                Change::replace('modifiersName'),
            ],
        );

        self::assertMatchesRegularExpression(
            '/^\d{14}Z$/',
            $this->entry->get('modifyTimestamp')?->firstValue() ?? '',
        );
        self::assertSame(
            'cn=admin,dc=example,dc=com',
            $this->entry->get('modifiersName')?->firstValue(),
        );
    }

    public function test_apply_for_modify_restamps_the_modify_bookkeeping_a_later_change_removes(): void
    {
        $this->subject->applyForModify(
            $this->entry,
            $this->boundContext('cn=admin,dc=example,dc=com'),
            [
                Change::replace('modifyTimestamp', '20200102000000Z'),
                Change::delete('modifyTimestamp'),
                Change::replace('modifiersName', 'cn=Joe,dc=example,dc=com'),
                Change::delete('modifiersName'),
            ],
        );

        self::assertMatchesRegularExpression(
            '/^\d{14}Z$/',
            $this->entry->get('modifyTimestamp')?->firstValue() ?? '',
        );
        self::assertSame(
            'cn=admin,dc=example,dc=com',
            $this->entry->get('modifiersName')?->firstValue(),
        );
    }

    public function test_apply_for_modify_refuses_a_supplied_create_timestamp_in_the_future(): void
    {
        $this->entry->set('createTimestamp', '20990101000000Z');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->applyForModify(
            $this->entry,
            $this->anonymousContext(),
            [Change::replace('createTimestamp', '20990101000000Z')],
        );
    }

    public function test_apply_for_modify_does_not_judge_timestamps_the_changes_do_not_supply(): void
    {
        $this->entry->set('createTimestamp', '20990101000000Z');

        $this->subject->applyForModify(
            $this->entry,
            $this->anonymousContext(),
            [Change::replace('description', 'changed')],
        );

        self::assertSame(
            '20990101000000Z',
            $this->entry->get('createTimestamp')?->firstValue(),
        );
    }

    public function test_apply_for_add_with_schema_but_no_object_class_skips_structural_object_class(): void
    {
        $schema = new Schema();
        $subject = new OperationalAttributeGenerator($schema);

        $subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        self::assertNull($this->entry->get('structuralObjectClass'));
    }

    public function test_apply_for_modify_updates_modify_timestamp(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );
        $originalCreate = $this->entry->get('createTimestamp')?->getValues()[0];
        $originalModify = $this->entry->get('modifyTimestamp')?->getValues()[0];

        $this->subject->applyForModify(
            $this->entry,
            $this->anonymousContext(),
        );

        $updatedModify = $this->entry->get('modifyTimestamp')?->getValues()[0];

        self::assertMatchesRegularExpression(
            '/^\d{14}Z$/',
            $updatedModify ?? '',
        );
        // createTimestamp must remain unchanged.
        self::assertSame(
            $originalCreate,
            $this->entry->get('createTimestamp')?->getValues()[0],
        );
        // modifyTimestamp may equal createTimestamp when called in the same second — just verify it's set.
        self::assertNotNull($originalModify);
        self::assertNotNull($updatedModify);
    }

    public function test_apply_for_modify_updates_modifiers_name(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        $this->subject->applyForModify(
            $this->entry,
            $this->boundContext('cn=Admin,dc=example,dc=com'),
        );

        self::assertSame(
            'cn=Admin,dc=example,dc=com',
            $this->entry->get('modifiersName')?->getValues()[0],
        );
    }

    public function test_apply_for_modify_under_a_bookkeeping_context_keeps_the_modify_metadata(): void
    {
        $this->entry->set(
            'modifyTimestamp',
            '20200101000000Z',
        );
        $this->entry->set(
            'modifiersName',
            'cn=Admin,dc=example,dc=com',
        );

        $this->subject->applyForModify(
            $this->entry,
            WriteContext::bookkeeping(
                new SystemToken(),
                new ControlBag(),
            ),
        );

        self::assertSame(
            ['20200101000000Z'],
            $this->entry->get('modifyTimestamp')?->getValues(),
        );
        self::assertSame(
            ['cn=Admin,dc=example,dc=com'],
            $this->entry->get('modifiersName')?->getValues(),
        );
    }

    public function test_apply_for_modify_under_a_bookkeeping_context_still_supplies_implied_classes(): void
    {
        $entry = $this->personEntry('inetOrgPerson');

        $this->classAwareGenerator()->applyForModify(
            $entry,
            WriteContext::bookkeeping(
                new SystemToken(),
                new ControlBag(),
            ),
        );

        self::assertSame(
            ['inetOrgPerson', 'person', 'top'],
            $entry->get('objectClass')?->getValues(),
        );
    }

    public function test_apply_for_modify_does_not_change_creators_name(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->boundContext('cn=Creator,dc=example,dc=com'),
        );

        $this->subject->applyForModify(
            $this->entry,
            $this->boundContext('cn=Modifier,dc=example,dc=com'),
        );

        self::assertSame(
            'cn=Creator,dc=example,dc=com',
            $this->entry->get('creatorsName')?->getValues()[0],
        );
    }

    public function test_apply_for_modify_does_not_change_entry_uuid(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );
        $originalUuid = $this->entry->get('entryUUID')?->getValues()[0];

        $this->subject->applyForModify(
            $this->entry,
            $this->anonymousContext(),
        );

        self::assertSame(
            $originalUuid,
            $this->entry->get('entryUUID')?->getValues()[0],
        );
    }

    public function test_uuid_format_is_valid_rfc4122_v4(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        $uuid = $this->entry->get('entryUUID')?->getValues()[0] ?? '';

        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $uuid,
            'UUID must match RFC 4122 v4 format with correct version and variant bits.',
        );
    }

    public function test_timestamp_matches_generalized_time_format(): void
    {
        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        $ts = $this->entry->get('createTimestamp')?->getValues()[0] ?? '';

        self::assertMatchesRegularExpression(
            '/^\d{4}\d{2}\d{2}\d{2}\d{2}\d{2}Z$/',
            $ts,
            'Timestamp must be in generalized time format YYYYMMDDHHmmssZ.',
        );
    }

    public function test_apply_for_bulk_load_fills_entry_uuid_when_missing(): void
    {
        $this->subject->applyForBulkLoad($this->entry);

        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $this->entry->get('entryUUID')?->getValues()[0] ?? '',
        );
    }

    public function test_apply_for_add_generates_an_entry_uuid_the_entry_names_without_a_value(): void
    {
        $this->entry->add(new Attribute('entryUUID'));

        $this->subject->applyForAdd(
            $this->entry,
            $this->anonymousContext(),
        );

        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $this->entry->get('entryUUID')?->getValues()[0] ?? '',
        );
    }

    public function test_apply_for_bulk_load_generates_an_entry_uuid_the_entry_names_without_a_value(): void
    {
        $this->entry->add(new Attribute('entryUUID'));

        $this->subject->applyForBulkLoad($this->entry);

        self::assertCount(
            1,
            $this->entry->get('entryUUID')?->getValues() ?? [],
        );
    }

    public function test_apply_for_bulk_load_stamps_a_create_timestamp_the_entry_names_without_a_value(): void
    {
        $this->entry->add(new Attribute('createTimestamp'));

        $this->subject->applyForBulkLoad($this->entry);

        self::assertMatchesRegularExpression(
            '/^\d{14}Z$/',
            $this->entry->get('createTimestamp')?->getValues()[0] ?? '',
        );
    }

    public function test_apply_for_bulk_load_fills_create_and_modify_timestamps_when_missing(): void
    {
        $this->subject->applyForBulkLoad($this->entry);

        self::assertMatchesRegularExpression(
            '/^\d{14}Z$/',
            $this->entry->get('createTimestamp')?->getValues()[0] ?? '',
        );
        self::assertSame(
            $this->entry->get('createTimestamp')?->getValues()[0],
            $this->entry->get('modifyTimestamp')?->getValues()[0],
        );
    }

    public function test_apply_for_bulk_load_defaults_creator_and_modifier_to_empty_string(): void
    {
        $this->subject->applyForBulkLoad($this->entry);

        self::assertSame(
            '',
            $this->entry->get('creatorsName')?->getValues()[0],
        );
        self::assertSame(
            '',
            $this->entry->get('modifiersName')?->getValues()[0],
        );
    }

    public function test_apply_for_bulk_load_attributes_creator_and_modifier_to_the_actor_dn(): void
    {
        $this->subject->applyForBulkLoad(
            $this->entry,
            'cn=Importer,dc=example,dc=com',
        );

        self::assertSame(
            'cn=Importer,dc=example,dc=com',
            $this->entry->get('creatorsName')?->getValues()[0],
        );
        self::assertSame(
            'cn=Importer,dc=example,dc=com',
            $this->entry->get('modifiersName')?->getValues()[0],
        );
    }

    public function test_apply_for_bulk_load_preserves_operational_attributes_supplied_by_the_source(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
            new Attribute('entryUUID', '11111111-2222-4333-8444-555555555555'),
            new Attribute('createTimestamp', '19990101000000Z'),
            new Attribute('creatorsName', 'cn=Original,dc=example,dc=com'),
        );

        $this->subject->applyForBulkLoad(
            $entry,
            'cn=Importer,dc=example,dc=com',
        );

        self::assertSame(
            '11111111-2222-4333-8444-555555555555',
            $entry->get('entryUUID')?->getValues()[0],
        );
        self::assertSame(
            '19990101000000Z',
            $entry->get('createTimestamp')?->getValues()[0],
        );
        self::assertSame(
            'cn=Original,dc=example,dc=com',
            $entry->get('creatorsName')?->getValues()[0],
        );
    }

    public function test_apply_for_bulk_load_sets_structural_object_class_with_schema(): void
    {
        $top = new ObjectClass(
            oid: '2.5.6.0',
            names: ['top'],
            type: ObjectClassType::AbstractClass,
        );
        $person = new ObjectClass(
            oid: '2.5.6.6',
            names: ['person'],
            superClassOids: ['2.5.6.0'],
        );

        $schema = (new Schema())
            ->addObjectClass($top)
            ->addObjectClass($person);

        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
            new Attribute('objectClass', 'top', 'person'),
        );

        (new OperationalAttributeGenerator($schema))->applyForBulkLoad($entry);

        self::assertSame(
            'person',
            $entry->get('structuralObjectClass')?->getValues()[0],
        );
    }

    private function classAwareGenerator(bool $stampsStructuralClass = true): OperationalAttributeGenerator
    {
        return new OperationalAttributeGenerator(
            (new Schema())
                ->addObjectClass(new ObjectClass(
                    oid: '2.5.6.0',
                    names: ['top'],
                    type: ObjectClassType::AbstractClass,
                ))
                ->addObjectClass(new ObjectClass(
                    oid: '2.5.6.6',
                    names: ['person'],
                    superClassOids: ['2.5.6.0'],
                ))
                ->addObjectClass(new ObjectClass(
                    oid: '2.16.840.1.113730.3.2.2',
                    names: ['inetOrgPerson'],
                    superClassOids: ['2.5.6.6'],
                )),
            $stampsStructuralClass,
        );
    }

    private function personEntry(string ...$objectClasses): Entry
    {
        return new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
            new Attribute('objectClass', ...$objectClasses),
        );
    }

    private function anonymousContext(): WriteContext
    {
        return new WriteContext(
            new AnonToken(),
            new ControlBag(),
        );
    }

    private function boundContext(string $dn): WriteContext
    {
        return new WriteContext(
            BindToken::fromDn($dn),
            new ControlBag(),
        );
    }
}
