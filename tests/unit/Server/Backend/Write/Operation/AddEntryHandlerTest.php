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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\ReadEntry\PostReadControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryUuidTakenException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolation;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolationDisposition;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolations;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Backend\Write\WriteHandlerTestTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class AddEntryHandlerTest extends TestCase
{
    use WriteHandlerTestTrait;

    private const SUPPLIED_UUID = '597ae2f6-16a6-1027-98f4-d28b5365dc14';

    protected function setUp(): void
    {
        $this->writeGraph();
    }

    public function test_it_stores_the_entry(): void
    {
        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $this->context(),
        );

        self::assertNotNull($this->find('cn=New,dc=example,dc=com'));
    }

    public function test_it_does_not_repeat_a_naming_value_held_under_an_equivalent_spelling(): void
    {
        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=Über,dc=example,dc=com'),
                new Attribute('cn', 'über'),
            )),
            $this->context(),
        );

        self::assertSame(
            ['über'],
            $this->find('cn=Über,dc=example,dc=com')?->get('cn')?->getValues(),
        );
    }

    public function test_the_added_entry_is_kept_for_a_post_read(): void
    {
        $context = $this->controlledContext(new PostReadControl('cn'));

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $context,
        );

        $postRead = $context->controlEvaluator()?->postReadEntry();
        self::assertNotNull($postRead);
        self::assertSame(
            ['New'],
            $postRead->get('cn')?->getValues(),
        );
        self::assertNotNull($postRead->get('entryUUID'));
    }

    public function test_a_failing_assertion_refuses_the_add_and_stores_nothing(): void
    {
        try {
            $this->adds()->handle(
                new AddCommand(new Entry(
                    new Dn('cn=New,dc=example,dc=com'),
                    new Attribute('cn', 'New'),
                )),
                $this->controlledContext(Controls::assertion(Filters::equal('cn', 'Other'))),
            );
            self::fail('The assertion should have refused the add.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ASSERTION_FAILED,
                $e->getCode(),
            );
        }

        self::assertNull($this->find('cn=New,dc=example,dc=com'));
    }

    public function test_an_assertion_is_evaluated_against_the_entry_as_it_will_be_stored(): void
    {
        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $this->controlledContext(Controls::assertion(Filters::and(
                Filters::equal('cn', 'New'),
                Filters::present('entryUUID'),
            ))),
        );

        self::assertNotNull($this->find('cn=New,dc=example,dc=com'));
    }

    public function test_a_missing_parent_answers_before_the_assertion(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,ou=Missing,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $this->controlledContext(Controls::assertion(Filters::equal('cn', 'Other'))),
        );
    }

    public function test_an_existing_entry_answers_before_the_assertion(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ENTRY_ALREADY_EXISTS);

        $this->adds()->handle(
            new AddCommand($this->anotherAlice()),
            $this->controlledContext(Controls::assertion(Filters::equal('cn', 'Other'))),
        );
    }

    public function test_it_refuses_an_entry_that_already_exists(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ENTRY_ALREADY_EXISTS);

        $this->adds()->handle(
            new AddCommand($this->anotherAlice()),
            $this->context(),
        );
    }

    public function test_it_refuses_an_entry_whose_parent_does_not_exist(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,ou=Missing,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $this->context(),
        );
    }

    public function test_a_missing_parent_carries_the_deepest_ancestor_as_the_matched_dn(): void
    {
        try {
            $this->adds()->handle(
                new AddCommand(new Entry(
                    new Dn('cn=New,ou=Missing,dc=example,dc=com'),
                    new Attribute('cn', 'New'),
                )),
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

    public function test_it_refuses_an_entry_placed_beneath_an_alias_naming_the_alias(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage(...[...$this->fixture(), $this->aliasToAlice()]));

        try {
            $this->adds()->handle(
                new AddCommand(new Entry(
                    new Dn('cn=New,cn=Ptr,dc=example,dc=com'),
                    new Attribute('cn', 'New'),
                )),
                $this->context(),
            );
            self::fail('An entry beneath an alias should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ALIAS_PROBLEM,
                $e->getCode(),
            );
            self::assertSame(
                'cn=Ptr,dc=example,dc=com',
                $e->getMatchedDn()?->toString(),
            );
        }

        self::assertNull($this->find('cn=New,cn=Ptr,dc=example,dc=com'));
    }

    public function test_a_system_write_may_place_an_entry_beneath_an_alias(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage(...[...$this->fixture(), $this->aliasToAlice()]));

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,cn=Ptr,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $this->systemContext(),
        );

        self::assertNotNull($this->find('cn=New,cn=Ptr,dc=example,dc=com'));
    }

    public function test_a_system_write_may_create_a_naming_context_root(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage());

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('dc=example,dc=com'),
                new Attribute('dc', 'example'),
            )),
            $this->systemContext(),
        );

        self::assertNotNull($this->find('dc=example,dc=com'));
    }

    public function test_a_system_write_may_not_create_an_entry_under_a_missing_parent(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage());

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('dc=example,dc=com'),
                new Attribute('dc', 'example'),
            )),
            $this->systemContext(),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=orphan,ou=absent,dc=example,dc=com'),
                new Attribute('cn', 'orphan'),
            )),
            $this->systemContext(),
        );
    }

    public function test_a_client_write_may_create_a_declared_naming_contexts_root(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage());

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('dc=example,dc=com'),
                new Attribute('dc', 'example'),
            )),
            $this->context(),
        );

        self::assertNotNull($this->find('dc=example,dc=com'));
    }

    #[DataProvider('outsideEveryNamingContextProvider')]
    public function test_no_write_may_create_an_entry_outside_every_naming_context(
        string $dn,
        bool $isSystem,
    ): void {
        $this->writeGraph(EntryFixture::inMemoryStorage());

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn($dn),
                new Attribute(
                    'cn',
                    'x',
                ),
            )),
            $isSystem ? $this->systemContext() : $this->context(),
        );
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function outsideEveryNamingContextProvider(): iterable
    {
        foreach (['client' => false, 'system' => true] as $writer => $isSystem) {
            yield "$writer: a root no context declares" => [
                'o=nowhere',
                $isSystem,
            ];
            yield "$writer: an entry beneath it" => [
                'cn=x,o=nowhere',
                $isSystem,
            ];
            yield "$writer: the parent of a declared suffix" => [
                'dc=com',
                $isSystem,
            ];
        }
    }

    #[DataProvider('validationModeProvider')]
    public function test_an_add_outside_every_naming_context_is_refused_before_the_schema_is_consulted(
        SchemaValidationMode $mode,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Alice,o=nowhere',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Smith'],
                    'hasSubordinates' => ['TRUE'],
                ],
            )),
            $this->context(),
        );
    }

    public function test_it_stamps_the_operational_attributes(): void
    {
        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $this->context(),
        );

        $stored = $this->find('cn=New,dc=example,dc=com');
        self::assertNotNull($stored);
        self::assertNotNull($stored->get('createTimestamp'));
        self::assertNotNull($stored->get('modifyTimestamp'));
        self::assertNotNull($stored->get('creatorsName'));
        self::assertNotNull($stored->get('modifiersName'));
        self::assertNotNull($stored->get('entryUUID'));
    }

    public function test_a_storage_failure_propagates_carrying_its_result_code(): void
    {
        $ioException = new StorageIoException('Unable to publish the storage update.');
        $transaction = $this->createMock(TransactionalWriteInterface::class);
        $transaction->method('atomic')
            ->willThrowException($ioException);
        $this->writeGraph(sharedInstances: [TransactionalWriteInterface::class => $transaction]);

        try {
            $this->adds()->handle(
                new AddCommand(new Entry(
                    new Dn('cn=New,dc=example,dc=com'),
                    new Attribute('cn', 'New'),
                )),
                $this->context(),
            );
            self::fail('Expected StorageIoException was not thrown.');
        } catch (StorageIoException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE,
                $e->getCode(),
            );
            self::assertSame(
                'The backend storage is currently unavailable.',
                $e->getDiagnostic(),
            );
        }
    }

    public function test_a_strict_validator_rejects_an_invalid_entry(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::OBJECT_CLASS_VIOLATION);

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=Invalid,dc=example,dc=com'),
                new Attribute('cn', 'Invalid'),
            )),
            $this->context(),
        );
    }

    public function test_a_strict_validator_accepts_a_valid_entry(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=Alice,dc=example,dc=com'),
                new Attribute('objectClass', 'top', 'person'),
                new Attribute('cn', 'Alice'),
                new Attribute('sn', 'Smith'),
            )),
            $this->context(),
        );

        self::assertNotNull($this->find('cn=Alice,dc=example,dc=com'));
    }

    #[DataProvider('validationModeProvider')]
    public function test_an_add_supplying_a_derived_attribute_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Alice,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Smith'],
                    'hasSubordinates' => ['TRUE'],
                ],
            )),
            $this->context(),
        );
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

    #[DataProvider('validationModeProvider')]
    public function test_an_add_holding_more_passwords_than_allowed_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Alice,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Smith'],
                    'userPassword' => [
                        'first',
                        'second',
                    ],
                ],
            )),
            $this->context(),
        );
    }

    public function test_an_add_with_a_pre_hashed_password_from_a_non_administrator_is_refused(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('cn', 'New'),
                new Attribute('userPassword', '{SSHA}c2FsdGVkaGFzaA=='),
            )),
            $this->context(),
        );
    }

    public function test_an_add_supplying_a_pre_hashed_password_is_stored_when_any_writer_may_supply_one(): void
    {
        $options = TestServerOptions::unvalidatedCore();
        $options->getInitialSettings()->setPasswords(new PasswordSettings(allowPreHashedPasswords: true));
        $this->writeGraph(
            EntryFixture::inMemoryStorage(...$this->fixture()),
            $options,
        );

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('cn', 'New'),
                new Attribute('userPassword', '{SSHA}c2FsdGVkaGFzaA=='),
            )),
            $this->context(),
        );

        self::assertSame(
            ['{SSHA}c2FsdGVkaGFzaA=='],
            $this->find('cn=New,dc=example,dc=com')?->get('userPassword')?->getValues(),
        );
    }

    #[DataProvider('operationalRdnProvider')]
    public function test_an_add_named_by_an_operational_attribute_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
        string $rdn,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NAMING_VIOLATION);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                $rdn . ',dc=example,dc=com',
                [
                    'objectClass' => ['device'],
                    'cn' => ['Named'],
                ],
            )),
            $this->context(),
        );
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, string}>
     */
    public static function operationalRdnProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield $mode->name . ' entryUUID' => [
                $mode,
                'entryUUID=a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
            ];
            yield $mode->name . ' createTimestamp' => [
                $mode,
                'createTimestamp=20200101000000Z',
            ];
        }
    }

    #[DataProvider('linkedRdnProvider')]
    public function test_an_add_named_by_a_linked_attribute_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
        string $rdn,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NAMING_VIOLATION);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                $rdn . ',dc=example,dc=com',
                [
                    'objectClass' => ['device', 'extensibleObject'],
                    'cn' => ['Named'],
                    'seeAlso' => ['dc=example,dc=com'],
                ],
            )),
            $this->context(),
        );
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, string}>
     */
    public static function linkedRdnProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield $mode->name . ' seeAlso' => [
                $mode,
                'seeAlso=dc=example\,dc=com',
            ];
            yield $mode->name . ' seeAlso by OID' => [
                $mode,
                '2.5.4.34=dc=example\,dc=com',
            ];
        }
    }

    #[DataProvider('confidentialRdnProvider')]
    public function test_an_add_named_by_a_confidential_attribute_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
        string $rdn,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NAMING_VIOLATION);
        self::expectExceptionMessage('The confidential attribute');

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                $rdn . ',dc=example,dc=com',
                [
                    'objectClass' => ['device', 'extensibleObject'],
                    'cn' => ['Named'],
                ],
            )),
            $this->context(),
        );
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, string}>
     */
    public static function confidentialRdnProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield $mode->name . ' userPassword' => [
                $mode,
                'userPassword=secret',
            ];
            yield $mode->name . ' userPassword by OID' => [
                $mode,
                '2.5.4.35=secret',
            ];
        }
    }

    #[DataProvider('repeatedRdnTypeProvider')]
    public function test_an_add_whose_rdn_repeats_a_type_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
        string $rdn,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_DN_SYNTAX);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                $rdn . ',dc=example,dc=com',
                [
                    'objectClass' => ['device'],
                    'cn' => ['a', 'b'],
                ],
            )),
            $this->context(),
        );
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, string}>
     */
    public static function repeatedRdnTypeProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield $mode->name . ' same value' => [
                $mode,
                'cn=a+cn=a',
            ];
            yield $mode->name . ' differing only by case' => [
                $mode,
                'cn=a+CN=A',
            ];
            yield $mode->name . ' by name and OID' => [
                $mode,
                'cn=a+2.5.4.3=a',
            ];
            yield $mode->name . ' two values' => [
                $mode,
                'cn=a+cn=b',
            ];
        }
    }

    public function test_an_add_whose_rdn_names_distinct_types_is_stored(): void
    {
        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=a+sn=b,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['a'],
                    'sn' => ['b'],
                ],
            )),
            $this->context(),
        );

        self::assertNotNull($this->find('cn=a+sn=b,dc=example,dc=com'));
    }

    #[DataProvider('validationModeProvider')]
    public function test_an_add_holding_two_entry_uuids_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Alice,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Smith'],
                    'entryUUID' => [
                        self::SUPPLIED_UUID,
                        'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
                    ],
                ],
            )),
            $this->context(),
        );
    }

    #[DataProvider('validationModeProvider')]
    public function test_an_add_supplying_an_attribute_twice_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ATTRIBUTE_OR_VALUE_EXISTS);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Alice,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Smith'],
                    'SN' => ['Jones'],
                ],
            )),
            $this->context(),
        );
    }

    public function test_an_added_schema_is_checked_beside_one_stored_while_it_waited(): void
    {
        $this->writeGraph(
            EntryFixture::inMemoryStorage(
                Entry::fromArray(
                    ConfigDn::Shared->value,
                    ['cn' => ['shared']],
                ),
                Entry::fromArray(
                    ConfigDn::Schemas->value,
                    ['cn' => ['schema']],
                ),
            ),
            sharedInstances: [
                SchemaFingerprintStoreInterface::class => $this->fingerprintThatStores(SchemaSetFixture::entry('colors')),
            ],
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->adds()->handle(
            new AddCommand(SchemaSetFixture::entry(
                'acme',
                ["( 1.3.6.1.4.1.99999.20.9 NAME 'acmeColor' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"],
            )),
            $this->context(),
        );
    }

    #[DataProvider('undefinableDescriptionProvider')]
    public function test_an_add_naming_an_attribute_no_schema_can_define_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
        string $description,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNDEFINED_ATTRIBUTE_TYPE);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Alice,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Smith'],
                    $description => ['value'],
                ],
            )),
            $this->context(),
        );
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, string}>
     */
    public static function undefinableDescriptionProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield "non-ASCII under {$mode->name}" => [
                $mode,
                'café',
            ];
            yield "control character under {$mode->name}" => [
                $mode,
                "a\tb",
            ];
            yield "empty option under {$mode->name}" => [
                $mode,
                'description;',
            ];
            yield "empty option beside the untagged attribute under {$mode->name}" => [
                $mode,
                'sn;',
            ];
            yield "numeric type under {$mode->name}" => [
                $mode,
                '1',
            ];
            yield "type holding an underscore under {$mode->name}" => [
                $mode,
                'x_y',
            ];
        }
    }

    #[DataProvider('validationModeProvider')]
    public function test_an_add_naming_a_type_beyond_the_storage_bound_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Alice,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Smith'],
                    'a' . str_repeat(
                        'b',
                        Attribute::MAX_DESCRIPTION_LENGTH,
                    ) => ['value'],
                ],
            )),
            $this->context(),
        );
    }

    #[DataProvider('validationModeProvider')]
    public function test_an_add_naming_an_option_beyond_the_storage_bound_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->validatedGraph($mode);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Alice,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Alice'],
                    'sn' => ['Smith'],
                    str_pad(
                        'description;x-',
                        Attribute::MAX_DESCRIPTION_LENGTH + 1,
                        'o',
                    ) => ['value'],
                ],
            )),
            $this->context(),
        );
    }

    public function test_an_add_naming_a_description_at_the_storage_bound_is_stored(): void
    {
        $description = str_pad(
            'description;x-',
            Attribute::MAX_DESCRIPTION_LENGTH,
            'o',
        );

        $this->adds()->handle(
            new AddCommand(Entry::fromArray(
                'cn=Bob,dc=example,dc=com',
                [
                    'objectClass' => ['person'],
                    'cn' => ['Bob'],
                    'sn' => ['Jones'],
                    $description => ['value'],
                ],
            )),
            $this->context(),
        );

        self::assertSame(
            'value',
            $this->find('cn=Bob,dc=example,dc=com')?->get($description)?->firstValue(),
        );
    }

    public function test_a_lenient_validator_records_the_violation_and_writes_anyway(): void
    {
        $this->validatedGraph(SchemaValidationMode::Lenient);
        $violations = new SchemaViolations();

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=Invalid,dc=example,dc=com'),
                new Attribute('cn', 'Invalid'),
            )),
            $this->violationContext($violations),
        );

        self::assertNotNull($this->find('cn=Invalid,dc=example,dc=com'));
        self::assertSame(
            [
                [ResultCode::OBJECT_CLASS_VIOLATION, SchemaViolationDisposition::RelaxedByPolicy],
                [ResultCode::OBJECT_CLASS_VIOLATION, SchemaViolationDisposition::RelaxedByPolicy],
            ],
            $this->outcomes($violations),
        );
    }

    public function test_the_relax_control_writes_a_no_user_modification_attribute_under_a_strict_validator(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);
        $violations = new SchemaViolations();

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=Alice,dc=example,dc=com'),
                new Attribute('objectClass', 'top', 'person'),
                new Attribute('cn', 'Alice'),
                new Attribute('sn', 'Smith'),
                new Attribute('createTimestamp', '20200101000000Z'),
            )),
            $this->violationContext($violations, Controls::relaxRules()),
        );

        self::assertNotNull($this->find('cn=Alice,dc=example,dc=com'));
        self::assertSame(
            [[ResultCode::CONSTRAINT_VIOLATION, SchemaViolationDisposition::RelaxedByControl]],
            $this->outcomes($violations),
        );
    }

    public function test_the_relax_control_keeps_a_supplied_entry_uuid(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);

        $this->adds()->handle(
            new AddCommand($this->personWithUuid('cn=Alice,dc=example,dc=com')),
            $this->violationContext(new SchemaViolations(), Controls::relaxRules()),
        );

        self::assertSame(
            self::SUPPLIED_UUID,
            $this->find('cn=Alice,dc=example,dc=com')?->get('entryUUID')?->firstValue(),
        );
    }

    public function test_the_relax_control_refuses_an_entry_uuid_another_entry_holds(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);
        $this->adds()->handle(
            new AddCommand($this->personWithUuid('cn=Alice,dc=example,dc=com')),
            $this->violationContext(new SchemaViolations(), Controls::relaxRules()),
        );

        $this->expectException(EntryUuidTakenException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->adds()->handle(
            new AddCommand($this->personWithUuid('cn=Bob,dc=example,dc=com')),
            $this->violationContext(new SchemaViolations(), Controls::relaxRules()),
        );
    }

    public function test_a_taken_entry_uuid_is_not_revealed_to_a_client_without_the_relax_control(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);
        $this->adds()->handle(
            new AddCommand($this->personWithUuid('cn=Alice,dc=example,dc=com')),
            $this->violationContext(new SchemaViolations(), Controls::relaxRules()),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('Attribute "entryUUID" cannot be set by users.');

        $this->adds()->handle(
            new AddCommand($this->personWithUuid('cn=Bob,dc=example,dc=com')),
            $this->violationContext(new SchemaViolations()),
        );
    }

    public function test_the_relax_control_does_not_excuse_an_entry_with_no_structural_class(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);
        $violations = new SchemaViolations();

        $code = null;
        try {
            $this->adds()->handle(
                new AddCommand(new Entry(
                    new Dn('cn=Invalid,dc=example,dc=com'),
                    new Attribute('cn', 'Invalid'),
                )),
                $this->violationContext($violations, Controls::relaxRules()),
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::OBJECT_CLASS_VIOLATION,
            $code,
        );
        self::assertNull($this->find('cn=Invalid,dc=example,dc=com'));
    }

    public function test_a_relaxed_violation_does_not_hide_one_the_control_cannot_excuse(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);
        $violations = new SchemaViolations();

        $code = null;
        try {
            $this->adds()->handle(
                new AddCommand(new Entry(
                    new Dn('cn=Alice,dc=example,dc=com'),
                    new Attribute('objectClass', 'top', 'person'),
                    new Attribute('cn', 'Alice'),
                    new Attribute('sn', 'Smith'),
                    new Attribute('createTimestamp', '20200101000000Z'),
                    new Attribute('description', 'same', 'SAME'),
                )),
                $this->violationContext($violations, Controls::relaxRules()),
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::ATTRIBUTE_OR_VALUE_EXISTS,
            $code,
        );
        self::assertSame(
            [
                [ResultCode::CONSTRAINT_VIOLATION, SchemaViolationDisposition::RelaxedByControl],
                [ResultCode::ATTRIBUTE_OR_VALUE_EXISTS, SchemaViolationDisposition::Rejected],
            ],
            $this->outcomes($violations),
        );
    }

    public function test_a_lenient_validator_does_not_excuse_equivalent_values(): void
    {
        $this->validatedGraph(SchemaValidationMode::Lenient);
        $violations = new SchemaViolations();

        $code = null;
        try {
            $this->adds()->handle(
                new AddCommand(new Entry(
                    new Dn('cn=Alice,dc=example,dc=com'),
                    new Attribute('objectClass', 'top', 'person'),
                    new Attribute('cn', 'Alice'),
                    new Attribute('sn', 'Smith'),
                    new Attribute('description', 'same', 'SAME'),
                )),
                $this->violationContext($violations),
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::ATTRIBUTE_OR_VALUE_EXISTS,
            $code,
        );
        self::assertNull($this->find('cn=Alice,dc=example,dc=com'));
    }

    public function test_the_relax_control_does_not_excuse_invalid_attribute_syntax(): void
    {
        $this->validatedGraph(SchemaValidationMode::Strict);
        $violations = new SchemaViolations();

        $code = null;
        try {
            $this->adds()->handle(
                new AddCommand($this->badSyntaxEntry()),
                $this->violationContext($violations, Controls::relaxRules()),
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            $code,
        );
        self::assertNull($this->find('cn=Alice,dc=example,dc=com'));
        self::assertSame(
            SchemaViolationDisposition::Rejected,
            $violations->all()[0]->disposition,
        );
    }

    public function test_a_lenient_validator_does_not_excuse_invalid_attribute_syntax(): void
    {
        $this->validatedGraph(SchemaValidationMode::Lenient);
        $violations = new SchemaViolations();

        $code = null;
        try {
            $this->adds()->handle(
                new AddCommand($this->badSyntaxEntry()),
                $this->violationContext($violations),
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            $code,
        );
        self::assertNull($this->find('cn=Alice,dc=example,dc=com'));
        self::assertSame(
            SchemaViolationDisposition::Rejected,
            $violations->all()[0]->disposition,
        );
    }

    public function test_it_is_journaled_when_a_recorder_is_configured(): void
    {
        $journal = $this->journaledGraph();

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $this->context(),
        );

        $records = iterator_to_array($journal->read());
        self::assertCount(
            1,
            $records,
        );
        self::assertSame(
            ChangeType::Add,
            $records[0]->change->changeType,
        );
        self::assertNotSame(
            '',
            $records[0]->change->entryUuid,
        );
    }

    public function test_nothing_is_journaled_without_a_recorder(): void
    {
        $journal = new InMemoryChangeJournal();
        $this->writeGraph(
            EntryFixture::inMemoryStorage(new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example'))),
            sharedInstances: [ChangeJournalInterface::class => $journal],
        );

        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('cn=New,dc=example,dc=com'),
                new Attribute('cn', 'New'),
            )),
            $this->context(),
        );

        self::assertSame(
            0,
            $journal->latestSeq(),
        );
    }

    /**
     * Validation is opted into by the tests that assert on it, rather than applied to every fixture here.
     */
    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::unvalidatedCore();
    }

    private function validatedGraph(SchemaValidationMode $mode): void
    {
        $this->writeGraph(
            EntryFixture::inMemoryStorage($this->base),
            TestServerOptions::validatedCore($mode),
        );
    }

    private function journaledGraph(): InMemoryChangeJournal
    {
        $journal = new InMemoryChangeJournal();

        // Seeded directly so only the operation under test is journaled.
        $this->writeGraph(
            EntryFixture::inMemoryStorage(new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example'))),
            TestServerOptions::unvalidatedCore()
                ->setChangeJournalConfig(new ChangeJournalConfig()),
            [ChangeJournalInterface::class => $journal],
        );

        return $journal;
    }

    private function fingerprintThatStores(Entry $entry): SchemaFingerprintStoreInterface
    {
        $fingerprints = $this->createStub(SchemaFingerprintStoreInterface::class);
        $fingerprints
            ->method('lockSchemaFingerprint')
            ->willReturnCallback(function () use ($entry): void {
                $this->storage->store(EntryFixture::withUuid($entry));
            });

        return $fingerprints;
    }

    private function anotherAlice(): Entry
    {
        return new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('objectClass', 'person'),
            new Attribute('cn', 'Alice'),
        );
    }

    private function badSyntaxEntry(): Entry
    {
        return new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('objectClass', 'top', 'person'),
            new Attribute('cn', 'Alice'),
            new Attribute('sn', 'Smith'),
            new Attribute('seeAlso', 'not a dn'),
        );
    }

    private function violationContext(
        SchemaViolations $violations,
        Control ...$controls,
    ): WriteContext {
        return new WriteContext(
            new AnonToken(),
            new ControlBag(...$controls),
            schemaViolations: $violations,
        );
    }

    private function personWithUuid(string $dn): Entry
    {
        return new Entry(
            new Dn($dn),
            new Attribute('objectClass', 'top', 'person'),
            new Attribute('cn', (string) (new Dn($dn))->getRdn()->getValue()),
            new Attribute('sn', 'Smith'),
            new Attribute('entryUUID', self::SUPPLIED_UUID),
        );
    }

    /**
     * @return list<array{int, SchemaViolationDisposition}>
     */
    private function outcomes(SchemaViolations $violations): array
    {
        return array_values(array_map(
            static fn(SchemaViolation $recorded): array => [
                $recorded->violation->code,
                $recorded->disposition,
            ],
            $violations->all(),
        ));
    }
}
