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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\ReadEntry\PostReadControl;
use FreeDSx\Ldap\Control\ReadEntry\PreReadControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordGuessRefusedException;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolationDisposition;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolations;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\SystemToken;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Backend\Write\WriteHandlerTestTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class UpdateEntryHandlerTest extends TestCase
{
    use WriteHandlerTestTrait;

    private const ALICE = 'cn=Alice,dc=example,dc=com';

    private const ADMINS = 'cn=Admins,dc=example,dc=com';

    private const MAX_ATTRIBUTE_VALUES = 16;

    private const MAX_VALUE_BYTES = 1024;

    private const MAX_ENTRY_BYTES = 65_536;

    protected function setUp(): void
    {
        $this->writeGraph();
    }

    public function test_it_adds_an_attribute_value(): void
    {
        $this->modify(new Change(Change::TYPE_ADD, 'mail', 'alice@example.com'));

        $entry = $this->find(self::ALICE);
        self::assertNotNull($entry);
        self::assertTrue($entry->get('mail')?->has('alice@example.com'));
    }

    public function test_it_adds_a_linked_value_without_restating_the_others(): void
    {
        $this->seedAdmins();

        $this->modifyAdmins(new Change(Change::TYPE_ADD, 'member', self::ALICE));

        self::assertEqualsCanonicalizing(
            ['cn=Bob,ou=People,dc=example,dc=com', self::ALICE],
            $this->find(self::ADMINS)?->get('member')?->getValues(),
        );
    }

    public function test_it_removes_only_the_linked_value_it_names(): void
    {
        $this->seedAdmins(self::ALICE);

        $this->modifyAdmins(new Change(Change::TYPE_DELETE, 'member', self::ALICE));

        self::assertSame(
            ['cn=Bob,ou=People,dc=example,dc=com'],
            $this->find(self::ADMINS)?->get('member')?->getValues(),
        );
    }

    public function test_adding_then_deleting_a_member_in_one_modify_keeps_the_others(): void
    {
        $this->seedAdmins();

        $this->modifyAdmins(
            Change::add(
                'member',
                self::ALICE,
            ),
            Change::delete(
                'member',
                self::ALICE,
            ),
        );

        self::assertSame(
            ['cn=Bob,ou=People,dc=example,dc=com'],
            array_values($this->find(self::ADMINS)?->get('member')?->getValues() ?? []),
        );
    }

    public function test_deleting_then_adding_a_member_in_one_modify_keeps_it(): void
    {
        $this->seedAdmins(self::ALICE);

        $this->modifyAdmins(
            Change::delete(
                'member',
                self::ALICE,
            ),
            Change::add(
                'member',
                self::ALICE,
            ),
        );

        self::assertEqualsCanonicalizing(
            ['cn=Bob,ou=People,dc=example,dc=com', self::ALICE],
            $this->find(self::ADMINS)?->get('member')?->getValues(),
        );
    }

    public function test_it_replaces_a_linked_attribute_through_the_whole_entry(): void
    {
        $this->seedAdmins(self::ALICE);

        $this->modifyAdmins(new Change(Change::TYPE_REPLACE, 'member', self::ALICE));

        self::assertSame(
            [self::ALICE],
            $this->find(self::ADMINS)?->get('member')?->getValues(),
        );
    }

    public function test_it_adds_a_linked_value_when_a_control_reads_the_entry(): void
    {
        $this->seedAdmins();

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ADMINS),
                [new Change(Change::TYPE_ADD, 'member', self::ALICE)],
            ),
            $this->controlledContext(Controls::preRead('member')),
        );

        self::assertEqualsCanonicalizing(
            ['cn=Bob,ou=People,dc=example,dc=com', self::ALICE],
            $this->find(self::ADMINS)?->get('member')?->getValues(),
        );
    }

    public function test_it_adds_a_value_to_an_existing_attribute(): void
    {
        $this->modify(new Change(Change::TYPE_ADD, 'cn', 'Alicia'));

        $cn = $this->find(self::ALICE)?->get('cn');
        self::assertNotNull($cn);
        self::assertTrue($cn->has('Alice'));
        self::assertTrue($cn->has('Alicia'));
    }

    public function test_it_replaces_an_attribute_value(): void
    {
        $this->modify(new Change(Change::TYPE_REPLACE, 'description', 'a-new-value'));

        self::assertSame(
            ['a-new-value'],
            $this->find(self::ALICE)?->get('description')?->getValues(),
        );
    }

    public function test_it_deletes_an_attribute(): void
    {
        $this->modify(new Change(Change::TYPE_DELETE, 'userPassword'));

        self::assertNull($this->find(self::ALICE)?->get('userPassword'));
    }

    public function test_it_deletes_one_value_of_an_attribute(): void
    {
        $this->modify(new Change(Change::TYPE_DELETE, 'userPassword', 'secret'));

        self::assertFalse($this->find(self::ALICE)?->get('userPassword')?->has('secret') ?? false);
    }

    public function test_a_replace_with_no_values_clears_the_attribute(): void
    {
        $this->modify(new Change(Change::TYPE_REPLACE, 'userPassword'));

        self::assertNull($this->find(self::ALICE)?->get('userPassword'));
    }

    public function test_a_failing_assertion_refuses_the_modify_and_leaves_the_entry(): void
    {
        try {
            $this->updates()->handle(
                new UpdateCommand(
                    new Dn(self::ALICE),
                    [Change::replace('userPassword', 'changed')],
                ),
                $this->controlledContext(Controls::assertion(Filters::equal('cn', 'Nobody'))),
            );
            self::fail('The assertion should have refused the modify.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ASSERTION_FAILED,
                $e->getCode(),
            );
        }

        self::assertSame(
            ['secret'],
            $this->find(self::ALICE)?->get('userPassword')?->getValues(),
        );
    }

    public function test_a_missing_entry_answers_before_its_assertion(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->updates()->handle(
            new UpdateCommand(
                new Dn('cn=Nobody,dc=example,dc=com'),
                [Change::replace('sn', 'Nobody')],
            ),
            $this->controlledContext(Controls::assertion(Filters::equal('cn', 'Somebody'))),
        );
    }

    public function test_the_entries_around_the_modify_are_kept_for_the_read_controls(): void
    {
        $context = $this->controlledContext(
            new PreReadControl('userPassword'),
            new PostReadControl('userPassword'),
        );

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [Change::replace('userPassword', 'changed')],
            ),
            $context,
        );

        $kept = $context->controlEvaluator();
        self::assertNotNull($kept);
        self::assertSame(
            ['secret'],
            $kept->preReadEntry()?->get('userPassword')?->getValues(),
        );
        self::assertTrue($this->graph->get(PasswordStorageService::class)->verify(
            'changed',
            $kept->postReadEntry()?->get('userPassword')?->firstValue() ?? '',
        ));
    }

    public function test_it_refuses_an_entry_that_does_not_exist(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->updates()->handle(
            new UpdateCommand(
                new Dn('cn=Nobody,dc=example,dc=com'),
                [new Change(Change::TYPE_REPLACE, 'cn', 'Nobody')],
            ),
            $this->context(),
        );
    }

    public function test_a_missing_entry_carries_the_deepest_ancestor_as_the_matched_dn(): void
    {
        try {
            $this->updates()->handle(
                new UpdateCommand(
                    new Dn('cn=Nobody,dc=example,dc=com'),
                    [new Change(Change::TYPE_REPLACE, 'cn', 'Nobody')],
                ),
                $this->context(),
            );
            self::fail('Expected OperationException was not thrown.');
        } catch (OperationException $e) {
            self::assertSame(
                'dc=example,dc=com',
                $e->getMatchedDn()?->toString(),
            );
        }
    }

    public function test_it_refreshes_the_modify_operational_attributes(): void
    {
        $this->modify(Change::replace(new Attribute('userPassword', 'newSecret')));

        $updated = $this->find(self::ALICE);
        self::assertNotNull($updated);
        self::assertNotNull($updated->get('modifyTimestamp'));
        self::assertNotNull($updated->get('modifiersName'));
    }

    public function test_a_storage_failure_propagates_carrying_its_result_code(): void
    {
        $transaction = $this->createMock(TransactionalWriteInterface::class);
        $transaction->method('atomic')
            ->willThrowException(new StorageIoException('Unable to stage the storage update.'));
        $this->writeGraph(sharedInstances: [TransactionalWriteInterface::class => $transaction]);

        self::expectException(StorageIoException::class);
        self::expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->modify(new Change(Change::TYPE_REPLACE, 'cn', 'Alicia'));
    }

    public function test_a_strict_validator_rejects_an_invalid_modification(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->modify(Change::replace(new Attribute('createTimestamp', '20240101000000Z')));
    }

    public function test_a_lenient_validator_records_the_violation_and_writes_anyway(): void
    {
        $this->validatedGraph(SchemaValidationMode::Lenient);
        $violations = new SchemaViolations();

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [Change::replace(new Attribute('createTimestamp', '20240101000000Z'))],
            ),
            new WriteContext(
                new AnonToken(),
                new ControlBag(),
                schemaViolations: $violations,
            ),
        );

        self::assertSame(
            '20240101000000Z',
            $this->find(self::ALICE)?->get('createTimestamp')?->firstValue(),
        );
        self::assertCount(
            1,
            $violations->all(),
        );
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $violations->all()[0]->violation->code,
        );
        self::assertSame(
            SchemaViolationDisposition::RelaxedByPolicy,
            $violations->all()[0]->disposition,
        );
    }

    #[DataProvider('serverOwnedChangeProvider')]
    public function test_a_change_to_a_server_owned_attribute_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
        Change $change,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->modify($change);
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, Change}>
     */
    public static function serverOwnedChangeProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield "replace entryUUID under {$mode->name}" => [
                $mode,
                Change::replace(
                    'entryUUID',
                    'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
                ),
            ];
            yield "add hasSubordinates under {$mode->name}" => [
                $mode,
                Change::add(
                    'hasSubordinates',
                    'TRUE',
                ),
            ];
            yield "add pwdPolicySubentry under {$mode->name}" => [
                $mode,
                Change::add(
                    'pwdPolicySubentry',
                    self::ADMINS,
                ),
            ];
            yield "add memberOf under {$mode->name}" => [
                $mode,
                Change::add(
                    'memberOf',
                    self::ADMINS,
                ),
            ];
        }
    }

    #[DataProvider('undefinableChangeProvider')]
    public function test_a_change_naming_an_attribute_no_schema_can_define_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
        Change $change,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNDEFINED_ATTRIBUTE_TYPE);

        $this->modify($change);
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, Change}>
     */
    public static function undefinableChangeProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield "replace under an empty option under {$mode->name}" => [
                $mode,
                Change::replace(
                    'description;',
                    'value',
                ),
            ];
            yield "delete under an empty option under {$mode->name}" => [
                $mode,
                Change::reset('sn;'),
            ];
            yield "add to a numeric type under {$mode->name}" => [
                $mode,
                Change::add(
                    '1',
                    'value',
                ),
            ];
        }
    }

    #[DataProvider('validationModeProvider')]
    public function test_a_change_growing_an_entry_past_its_size_limit_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->cappedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->modify(Change::add(
            'description',
            str_repeat(
                'y',
                100,
            ),
        ));
    }

    public function test_a_change_shrinking_an_entry_already_past_its_size_limit_is_stored(): void
    {
        $this->cappedGraph();
        $shorter = self::MAX_ENTRY_BYTES - 1;

        $this->modify(Change::replace(
            'description',
            str_repeat(
                'y',
                $shorter,
            ),
        ));

        self::assertSame(
            $shorter,
            strlen($this->find(self::ALICE)?->get('description')?->firstValue() ?? ''),
        );
    }

    public function test_a_change_growing_an_entry_already_past_its_size_limit_is_refused(): void
    {
        $this->cappedGraph();

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->modify(Change::add(
            'description',
            'more',
        ));
    }

    public function test_an_add_past_the_entry_size_limit_is_refused(): void
    {
        $this->cappedGraph();

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Bob,dc=example,dc=com',
                [
                    'objectClass' => [
                        'top',
                        'person',
                    ],
                    'cn' => 'Bob',
                    'sn' => 'Jones',
                    'description' => str_repeat(
                        'z',
                        self::MAX_ENTRY_BYTES,
                    ),
                ],
            )),
            $this->context(),
        );
    }

    public function test_a_rename_shrinking_an_entry_already_past_its_size_limit_is_stored(): void
    {
        $this->cappedGraph();

        $this->rename('cn=Al');

        self::assertNotNull($this->find('cn=Al,dc=example,dc=com'));
    }

    public function test_a_rename_growing_an_entry_already_past_its_size_limit_is_refused(): void
    {
        $this->cappedGraph();

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->rename(
            'cn=Alicia',
            false,
        );
    }

    public function test_a_bookkeeping_change_is_not_held_to_the_entry_size_limit(): void
    {
        $this->cappedGraph();

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [Change::add(
                    'description',
                    'more',
                )],
            ),
            WriteContext::bookkeeping(
                new SystemToken(),
                new ControlBag(),
            ),
        );

        self::assertTrue($this->find(self::ALICE)?->get('description')?->has('more'));
    }

    /**
     * @param list<string> $values
     */
    #[DataProvider('valuesPastACapProvider')]
    public function test_values_past_a_cap_are_refused(array $values): void
    {
        $this->valueCappedGraph();

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->modify(Change::add(
            'description',
            ...$values,
        ));
    }

    /**
     * @param list<string> $values
     */
    #[DataProvider('valuesPastACapProvider')]
    public function test_a_bookkeeping_change_is_not_held_to_the_value_caps(array $values): void
    {
        $this->valueCappedGraph();

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [Change::add(
                    'description',
                    ...$values,
                )],
            ),
            WriteContext::bookkeeping(
                new SystemToken(),
                new ControlBag(),
            ),
        );

        self::assertSame(
            $values,
            $this->find(self::ALICE)?->get('description')?->getValues(),
        );
    }

    /**
     * @return iterable<string, array{list<string>}>
     */
    public static function valuesPastACapProvider(): iterable
    {
        yield 'more values than an attribute may hold' => [array_map(
            strval(...),
            range(
                1,
                self::MAX_ATTRIBUTE_VALUES + 1,
            ),
        )];

        yield 'a value larger than one may be' => [[str_repeat(
            'x',
            self::MAX_VALUE_BYTES + 1,
        )]];
    }

    #[DataProvider('validationModeProvider')]
    public function test_a_change_naming_an_option_beyond_the_storage_bound_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->modify(Change::add(
            str_pad(
                'description;x-',
                Attribute::MAX_DESCRIPTION_LENGTH + 1,
                'o',
            ),
            'value',
        ));
    }

    /**
     * @return iterable<string, array{SchemaValidationMode}>
     */
    public static function validationModeProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield $mode->name => [$mode];
        }
    }

    public function test_a_system_write_bypasses_the_no_user_modification_check(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [Change::replace(new Attribute('createTimestamp', '20240101000000Z'))],
            ),
            $this->systemContext(),
        );

        self::assertSame(
            '20240101000000Z',
            $this->find(self::ALICE)?->get('createTimestamp')?->firstValue(),
        );
    }

    public function test_a_system_write_still_refuses_a_server_owned_attribute(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [Change::add(new Attribute('hasSubordinates', 'TRUE'))],
            ),
            $this->systemContext(),
        );
    }

    public function test_a_system_write_still_enforces_a_single_valued_attribute(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [Change::replace(new Attribute('createTimestamp', '20240101000000Z', '20240202000000Z'))],
            ),
            $this->systemContext(),
        );
    }

    public function test_a_linked_value_the_object_classes_do_not_permit_is_refused(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::OBJECT_CLASS_VIOLATION);

        $this->modify(Change::add(
            'member',
            self::ALICE,
        ));
    }

    public function test_a_linked_value_that_is_not_a_dn_is_refused_for_its_syntax(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);
        $this->storage->store(EntryFixture::withUuid(Entry::fromArray(
            self::ADMINS,
            [
                'objectClass' => ['groupOfNames'],
                'cn' => ['Admins'],
                'member' => [self::ALICE],
            ],
        )));

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_ATTRIBUTE_SYNTAX);

        $this->modifyAdmins(Change::add(
            'member',
            'not a dn',
        ));
    }

    public function test_a_linked_value_the_object_classes_do_not_permit_is_refused_when_a_control_reads_the_entry(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::OBJECT_CLASS_VIOLATION);

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [
                    Change::add(
                        'member',
                        self::ALICE,
                    ),
                ],
            ),
            $this->controlledContext(Controls::preRead('cn')),
        );
    }

    public function test_a_user_adding_a_second_assigned_password_policy_is_refused(): void
    {
        $this->storeAliceUnderAPolicy();

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->modify(Change::add(
            'freeDSxPasswordPolicy',
            self::ALICE,
        ));
    }

    public function test_a_system_write_adding_a_second_assigned_password_policy_is_refused(): void
    {
        $this->storeAliceUnderAPolicy();

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [
                    Change::add(
                        'freeDSxPasswordPolicy',
                        self::ALICE,
                    ),
                ],
            ),
            $this->systemContext(),
        );
    }

    public function test_it_is_journaled(): void
    {
        $journal = $this->journaledGraph();
        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('objectClass', 'person'),
                new Attribute('cn', 'seed'),
            )),
            $this->context(),
        );

        $this->updates()->handle(
            new UpdateCommand(
                new Dn('cn=New,dc=example,dc=com'),
                [new Change(Change::TYPE_ADD, 'mail', 'new@example.com')],
            ),
            $this->context(),
        );

        $records = iterator_to_array($journal->read());
        $last = end($records);
        self::assertInstanceOf(
            ChangeRecord::class,
            $last,
        );
        self::assertSame(
            ChangeType::Modify,
            $last->change->changeType,
        );
    }

    public function test_a_server_stamped_value_is_stored_apart_from_the_command_that_carried_it(): void
    {
        $stamp = Change::replace(
            'description',
            'stamped',
        );
        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [
                    Change::replace(
                        'sn',
                        'Smith',
                    ),
                ],
                [$stamp],
            ),
            $this->context(),
        );

        $stamp->getAttribute()->add('changed later');

        self::assertSame(
            ['stamped'],
            $this->find(self::ALICE)?->get('description')?->getValues(),
        );
    }

    public function test_a_server_stamped_replace_with_no_values_clears_the_attribute(): void
    {
        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [
                    Change::replace(
                        'sn',
                        'Smith',
                    ),
                ],
                [Change::replace('description')],
            ),
            $this->context(),
        );

        self::assertNull($this->find(self::ALICE)?->get('description'));
    }

    public function test_a_server_stamped_delete_removes_only_the_values_it_names(): void
    {
        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [
                    Change::replace(
                        'description',
                        'first',
                        'second',
                    ),
                ],
                [
                    Change::delete(
                        'description',
                        'first',
                    ),
                ],
            ),
            $this->context(),
        );

        self::assertSame(
            ['second'],
            $this->find(self::ALICE)?->get('description')?->getValues(),
        );
    }

    public function test_a_server_stamped_delete_skips_a_value_no_longer_held(): void
    {
        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [
                    Change::replace(
                        'description',
                        'second',
                    ),
                ],
                [
                    Change::delete(
                        'description',
                        'first',
                    ),
                ],
            ),
            $this->context(),
        );

        self::assertSame(
            ['second'],
            $this->find(self::ALICE)?->get('description')?->getValues(),
        );
    }

    public function test_a_server_stamped_delete_of_the_last_value_removes_the_attribute(): void
    {
        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                [
                    Change::replace(
                        'description',
                        'first',
                    ),
                ],
                [
                    Change::delete(
                        'description',
                        'first',
                    ),
                ],
            ),
            $this->context(),
        );

        self::assertNull($this->find(self::ALICE)?->get('description'));
    }

    public function test_adding_a_second_password_is_refused(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->modify(Change::add(
            'userPassword',
            'other',
        ));
    }

    public function test_a_self_delete_whose_cleartext_names_no_stored_password_is_refused_as_a_guess(): void
    {
        self::expectException(PasswordGuessRefusedException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_ATTRIBUTE);

        $this->modifyAsAlice(Change::delete(
            'userPassword',
            'wrong',
        ));
    }

    public function test_a_wrong_self_delete_behind_one_naming_another_stored_password_is_refused_as_a_guess(): void
    {
        $passwords = $this->graph->get(PasswordStorageService::class);
        $this->writeGraph(EntryFixture::inMemoryStorage(
            $this->base,
            new Entry(
                new Dn(self::ALICE),
                new Attribute(
                    'objectClass',
                    'person',
                ),
                new Attribute(
                    'cn',
                    'Alice',
                ),
                new Attribute(
                    'userPassword',
                    $passwords->encode('secret'),
                    $passwords->encode('other'),
                ),
            ),
        ));

        self::expectException(PasswordGuessRefusedException::class);

        $this->modifyAsAlice(
            Change::delete(
                'userPassword',
                'secret',
            ),
            Change::delete(
                'userPassword',
                'wrong',
            ),
        );
    }

    public function test_a_wrong_self_delete_behind_a_change_refused_first_is_not_a_guess(): void
    {
        try {
            $this->modifyAsAlice(
                Change::delete(
                    'description',
                    'absent',
                ),
                Change::delete(
                    'userPassword',
                    'wrong',
                ),
            );
            self::fail('The modify was not refused.');
        } catch (OperationException $e) {
            self::assertNotInstanceOf(
                PasswordGuessRefusedException::class,
                $e,
            );
            self::assertSame(
                ResultCode::NO_SUCH_ATTRIBUTE,
                $e->getCode(),
            );
        }
    }

    public function test_a_pre_hashed_password_replace_from_a_non_administrator_is_refused(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->modify(Change::replace(
            'userPassword',
            '{SSHA}c2FsdGVkaGFzaA==',
        ));
    }

    public function test_a_self_add_of_the_stored_form_of_the_password_answers_as_a_wrong_one_does(): void
    {
        $this->aliceStoring('{CLEAR}secret');

        $right = $this->answerAsAliceTo(Change::add(
            'userPassword',
            '{CLEAR}secret',
        ));

        self::assertSame(
            $this->answerAsAliceTo(Change::add(
                'userPassword',
                '{CLEAR}wrong',
            )),
            $right,
        );
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $right[0],
        );
    }

    /**
     * @return array<string, array{int}>
     */
    public static function storedFormChangeTypeProvider(): array
    {
        return [
            'replace' => [Change::TYPE_REPLACE],
            'leading delete' => [Change::TYPE_DELETE],
        ];
    }

    #[DataProvider('storedFormChangeTypeProvider')]
    public function test_a_self_change_naming_the_stored_form_of_the_password_answers_as_a_wrong_one_does(
        int $type,
    ): void {
        $this->aliceStoring('{CLEAR}secret');

        $right = $this->answerAsAliceTo(new Change(
            $type,
            'userPassword',
            '{CLEAR}secret',
        ));

        self::assertSame(
            $this->answerAsAliceTo(new Change(
                $type,
                'userPassword',
                '{CLEAR}wrong',
            )),
            $right,
        );
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $right[0],
        );
    }

    public function test_a_self_delete_of_the_stored_form_of_the_password_after_a_new_one_answers_as_a_wrong_one_does(): void
    {
        $this->aliceStoring('{CLEAR}secret');

        $right = $this->answerAsAliceTo(
            Change::add(
                'userPassword',
                'new-secret',
            ),
            Change::delete(
                'userPassword',
                '{CLEAR}secret',
            ),
        );

        self::assertSame(
            $this->answerAsAliceTo(
                Change::add(
                    'userPassword',
                    'new-secret',
                ),
                Change::delete(
                    'userPassword',
                    '{CLEAR}wrong',
                ),
            ),
            $right,
        );
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $right[0],
        );
    }

    /**
     * Validation is opted into by the tests that assert on it, rather than applied to every fixture here.
     */
    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::unvalidatedCore();
    }

    private function seedAdmins(string ...$members): void
    {
        $this->storage->store(EntryFixture::withUuid(new Entry(
            new Dn(self::ADMINS),
            new Attribute('objectClass', 'groupOfNames'),
            new Attribute('cn', 'Admins'),
            new Attribute('member', 'cn=Bob,ou=People,dc=example,dc=com', ...$members),
        )));
    }

    private function modifyAdmins(Change ...$changes): void
    {
        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ADMINS),
                $changes,
            ),
            new WriteContext(
                BindToken::fromDn(self::ALICE),
                new ControlBag(),
            ),
        );
    }

    private function modify(Change ...$changes): void
    {
        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                $changes,
            ),
            $this->context(),
        );
    }

    private function modifyAsAlice(Change ...$changes): void
    {
        $this->updates()->handle(
            new UpdateCommand(
                new Dn(self::ALICE),
                $changes,
            ),
            new WriteContext(
                BindToken::fromDn(self::ALICE),
                new ControlBag(),
            ),
        );
    }

    /**
     * @return array{int, string}
     */
    private function answerAsAliceTo(Change ...$changes): array
    {
        try {
            $this->modifyAsAlice(...$changes);
        } catch (OperationException $e) {
            return [
                $e->getCode(),
                $e->getMessage(),
            ];
        }

        return [
            ResultCode::SUCCESS,
            '',
        ];
    }

    private function aliceStoring(string $password): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage(
            $this->base,
            new Entry(
                new Dn(self::ALICE),
                new Attribute(
                    'objectClass',
                    'person',
                ),
                new Attribute(
                    'cn',
                    'Alice',
                ),
                new Attribute(
                    'userPassword',
                    $password,
                ),
            ),
        ));
    }

    private function rename(
        string $newRdn,
        bool $deleteOldRdn = true,
    ): void {
        $this->moves()->handle(
            new MoveCommand(
                new Dn(self::ALICE),
                Rdn::create($newRdn),
                $deleteOldRdn,
                null,
            ),
            $this->context(),
        );
    }

    /**
     * Alice's description alone fills the entry limit, which leaves the entry past it.
     */
    private function cappedGraph(SchemaValidationMode $mode = SchemaValidationMode::Off): void
    {
        $options = TestServerOptions::validated(
            $mode,
            SchemaResource::Core,
        );
        $options->getInitialSettings()->setEntryLimits(new EntryLimitSettings(
            maxValueBytes: 0,
            maxEntryBytes: self::MAX_ENTRY_BYTES,
        ));

        $this->writeGraph(
            EntryFixture::inMemoryStorage(
                new Entry(
                    new Dn('dc=example,dc=com'),
                    new Attribute(
                        'dc',
                        'example',
                    ),
                    new Attribute(
                        'objectClass',
                        'dcObject',
                    ),
                ),
                new Entry(
                    new Dn(self::ALICE),
                    new Attribute(
                        'objectClass',
                        'top',
                        'person',
                    ),
                    new Attribute(
                        'cn',
                        'Alice',
                    ),
                    new Attribute(
                        'sn',
                        'Smith',
                    ),
                    new Attribute(
                        'description',
                        str_repeat(
                            'x',
                            self::MAX_ENTRY_BYTES,
                        ),
                    ),
                ),
            ),
            $options,
        );
    }

    private function storeAliceUnderAPolicy(): void
    {
        $this->validatedGraph(
            SchemaValidationMode::Strict,
            SchemaResource::PasswordPolicy,
        );
        $this->storage->store(EntryFixture::withUuid(Entry::fromArray(
            self::ALICE,
            [
                'objectClass' => ['top', 'person'],
                'cn' => ['Alice'],
                'sn' => ['Smith'],
                'freeDSxPasswordPolicy' => ['dc=example,dc=com'],
            ],
        )));
    }

    private function valueCappedGraph(): void
    {
        $options = TestServerOptions::validatedCore(SchemaValidationMode::Strict);
        $options->getInitialSettings()->setEntryLimits(new EntryLimitSettings(
            maxAttributeValues: self::MAX_ATTRIBUTE_VALUES,
            maxValueBytes: self::MAX_VALUE_BYTES,
        ));

        $this->graphOfAlice($options);
    }

    private function validatedGraph(
        SchemaValidationMode $mode,
        SchemaResource ...$extra,
    ): void {
        $this->graphOfAlice(TestServerOptions::validated(
            $mode,
            SchemaResource::Core,
            ...$extra,
        ));
    }

    /**
     * A validated fixture needs an entry the core schema actually accepts.
     */
    private function graphOfAlice(ServerOptions $options): void
    {
        $this->writeGraph(
            EntryFixture::inMemoryStorage(
                new Entry(
                    new Dn('dc=example,dc=com'),
                    new Attribute('dc', 'example'),
                    new Attribute('objectClass', 'dcObject'),
                ),
                new Entry(
                    new Dn(self::ALICE),
                    new Attribute('objectClass', 'top', 'person'),
                    new Attribute('cn', 'Alice'),
                    new Attribute('sn', 'Smith'),
                ),
            ),
            $options,
        );
    }

    private function journaledGraph(): InMemoryChangeJournal
    {
        $journal = new InMemoryChangeJournal();

        // Seeded directly so only the operations under test are journaled.
        $this->writeGraph(
            EntryFixture::inMemoryStorage(new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example'))),
            TestServerOptions::unvalidatedCore()
                ->setChangeJournalConfig(new ChangeJournalConfig()),
            [ChangeJournalInterface::class => $journal],
        );

        return $journal;
    }
}
