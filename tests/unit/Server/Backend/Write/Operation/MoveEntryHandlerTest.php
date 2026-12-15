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

use FreeDSx\Ldap\Control\ReadEntry\PostReadControl;
use FreeDSx\Ldap\Control\ReadEntry\PreReadControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Backend\Write\WriteHandlerTestTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class MoveEntryHandlerTest extends TestCase
{
    use WriteHandlerTestTrait;

    private const ALICE = 'cn=Alice,dc=example,dc=com';

    private const UUID = 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d';

    private const NAMED_BY_UUID = 'entryUUID=' . self::UUID . ',dc=example,dc=com';

    private const LINKED_RDN_DN = 'seeAlso=cn=Bob\,ou=People\,dc=example\,dc=com,dc=example,dc=com';

    /**
     * @var list<string> Normalized DNs the pinned locator was asked to read.
     */
    private array $locatedDns = [];

    protected function setUp(): void
    {
        $this->writeGraph();
    }

    public function test_it_renames_the_entry(): void
    {
        $this->rename(self::ALICE, 'cn=Alicia');

        self::assertNull($this->find(self::ALICE));
        self::assertNotNull($this->find('cn=Alicia,dc=example,dc=com'));
    }

    public function test_it_creates_the_new_rdn_attribute_when_the_entry_lacks_it(): void
    {
        $this->rename(
            self::ALICE,
            'uid=alice',
            deleteOldRdn: false,
        );

        $entry = $this->find('uid=alice,dc=example,dc=com');
        self::assertNotNull($entry);
        self::assertTrue($entry->get('uid')?->has('alice'));
    }

    public function test_it_relocates_to_a_new_parent(): void
    {
        $this->addPeopleOu();

        $this->moves()->handle(
            new MoveCommand(
                new Dn(self::ALICE),
                Rdn::create('cn=Alice'),
                false,
                new Dn('ou=People,dc=example,dc=com'),
            ),
            $this->context(),
        );

        self::assertNull($this->find(self::ALICE));
        self::assertNotNull($this->find('cn=Alice,ou=People,dc=example,dc=com'));
    }

    public function test_it_refuses_an_entry_that_does_not_exist(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->rename('cn=Nobody,dc=example,dc=com', 'cn=Ghost');
    }

    #[DataProvider('validationModeProvider')]
    public function test_a_rename_naming_the_entry_by_an_entry_uuid_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->writeGraph(
            EntryFixture::inMemoryStorage(...$this->fixture()),
            TestServerOptions::validatedCore($mode),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NAMING_VIOLATION);

        $this->rename(
            self::ALICE,
            'entryUUID=a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
            deleteOldRdn: false,
        );
    }

    #[DataProvider('validationModeProvider')]
    public function test_a_rename_dropping_the_entry_uuid_that_named_the_entry_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->writeGraph(
            EntryFixture::inMemoryStorage(...[
                ...$this->fixture(),
                $this->namedByItsEntryUuid(),
            ]),
            TestServerOptions::validatedCore($mode),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->rename(
            self::NAMED_BY_UUID,
            'cn=Freed',
        );
    }

    #[DataProvider('repeatedRdnTypeProvider')]
    public function test_a_new_rdn_repeating_a_type_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
        string $newRdn,
    ): void {
        $this->writeGraph(
            EntryFixture::inMemoryStorage(...$this->fixture()),
            TestServerOptions::validatedCore($mode),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_DN_SYNTAX);

        $this->rename(
            self::ALICE,
            $newRdn,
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
                'cn=m+cn=m',
            ];
            yield $mode->name . ' by name and OID' => [
                $mode,
                'cn=m+2.5.4.3=m',
            ];
            yield $mode->name . ' two values' => [
                $mode,
                'cn=m+cn=n',
            ];
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function passwordRdnProvider(): array
    {
        return [
            'the stored password' => ['userPassword=secret'],
            'another password' => ['userPassword=other'],
            'by OID' => ['2.5.4.35=secret'],
        ];
    }

    #[DataProvider('passwordRdnProvider')]
    public function test_a_new_rdn_naming_a_confidential_attribute_is_refused(string $newRdn): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NAMING_VIOLATION);
        self::expectExceptionMessage('The confidential attribute');

        $this->rename(
            self::ALICE,
            $newRdn,
            deleteOldRdn: false,
        );
    }

    public function test_a_rename_keeping_the_entry_uuid_that_named_the_entry_succeeds(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage(...[
            ...$this->fixture(),
            $this->namedByItsEntryUuid(),
        ]));

        $this->rename(
            self::NAMED_BY_UUID,
            'cn=Freed',
            deleteOldRdn: false,
        );

        self::assertSame(
            [self::UUID],
            $this->find('cn=Freed,dc=example,dc=com')?->get('entryUUID')?->getValues(),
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

    public function test_a_failing_assertion_refuses_the_rename_and_leaves_the_entry(): void
    {
        try {
            $this->moves()->handle(
                new MoveCommand(
                    new Dn(self::ALICE),
                    Rdn::create('cn=Alicia'),
                    true,
                    null,
                ),
                $this->controlledContext(Controls::assertion(Filters::equal('cn', 'Nobody'))),
            );
            self::fail('The assertion should have refused the rename.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ASSERTION_FAILED,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->find(self::ALICE));
        self::assertNull($this->find('cn=Alicia,dc=example,dc=com'));
    }

    public function test_the_entries_around_the_rename_are_kept_for_the_read_controls(): void
    {
        $context = $this->controlledContext(
            new PreReadControl('cn'),
            new PostReadControl('cn'),
        );

        $this->moves()->handle(
            new MoveCommand(
                new Dn(self::ALICE),
                Rdn::create('cn=Alicia'),
                true,
                null,
            ),
            $context,
        );

        $kept = $context->controlEvaluator();
        self::assertNotNull($kept);
        self::assertSame(
            self::ALICE,
            $kept->preReadEntry()?->getDn()->toString(),
        );
        $postRead = $kept->postReadEntry();
        self::assertNotNull($postRead);
        self::assertSame(
            'cn=Alicia,dc=example,dc=com',
            $postRead->getDn()->toString(),
        );
        self::assertSame(
            ['Alicia'],
            $postRead->get('cn')?->getValues(),
        );
    }

    public function test_a_post_read_is_the_entry_as_stored_after_the_rename(): void
    {
        $this->readingBackAs($this->aliciaLinkingToHerself());
        $context = $this->controlledContext(new PostReadControl('seeAlso'));

        $this->moves()->handle(
            $this->renameAliceToAlicia(),
            $context,
        );

        self::assertSame(
            ['cn=Alicia,dc=example,dc=com'],
            $context->controlEvaluator()?->postReadEntry()?->get('seeAlso')?->getValues(),
        );
    }

    public function test_a_rename_without_a_post_read_reads_nothing_back(): void
    {
        $this->readingBackAs($this->aliciaLinkingToHerself());
        $context = $this->controlledContext(new PreReadControl('cn'));

        $this->moves()->handle(
            $this->renameAliceToAlicia(),
            $context,
        );

        self::assertContains(
            'cn=alice,dc=example,dc=com',
            $this->locatedDns,
        );
        self::assertNotContains(
            'cn=alicia,dc=example,dc=com',
            $this->locatedDns,
        );
        self::assertNull($context->controlEvaluator()?->postReadEntry());
    }

    public function test_it_relocates_an_entry_that_has_children(): void
    {
        $this->addPeopleOu();

        $this->moves()->handle(
            $this->renamePeopleToStaff(),
            $this->context(),
        );

        self::assertNotNull($this->find('ou=staff,dc=example,dc=com'));
        self::assertNull($this->find('ou=people,dc=example,dc=com'));
    }

    public function test_it_takes_the_descendants_with_it(): void
    {
        $this->addPeopleOu();

        $this->moves()->handle(
            $this->renamePeopleToStaff(),
            $this->context(),
        );

        self::assertNotNull($this->find('cn=bob,ou=staff,dc=example,dc=com'));
        self::assertNull($this->find('cn=bob,ou=people,dc=example,dc=com'));
    }

    public function test_it_refuses_a_new_superior_that_is_an_alias(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage(...[...$this->fixture(), $this->aliasToAlice()]));

        try {
            $this->moves()->handle(
                new MoveCommand(
                    new Dn('cn=Alice,dc=example,dc=com'),
                    Rdn::create('cn=Alice'),
                    true,
                    new Dn('cn=Ptr,dc=example,dc=com'),
                ),
                $this->context(),
            );
            self::fail('A move beneath an alias should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ALIAS_PROBLEM,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->find('cn=Alice,dc=example,dc=com'));
    }

    public function test_it_refuses_relocating_an_entry_beneath_itself(): void
    {
        $this->addPeopleOu();

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->moves()->handle(
            new MoveCommand(
                new Dn('ou=People,dc=example,dc=com'),
                Rdn::create('ou=Staff'),
                true,
                new Dn('cn=Bob,ou=People,dc=example,dc=com'),
            ),
            $this->context(),
        );
    }

    public function test_it_refuses_a_target_that_already_holds_subordinates(): void
    {
        // Seeded straight into storage: no write reaches this state, since one cannot land under a missing parent.
        $this->writeGraph(EntryFixture::inMemoryStorage(
            new Entry(
                new Dn('dc=example,dc=com'),
                new Attribute('dc', 'example'),
                new Attribute('objectClass', 'dcObject'),
            ),
            new Entry(
                new Dn('cn=Orphan,ou=Staff,dc=example,dc=com'),
                new Attribute('cn', 'Orphan'),
            ),
        ));
        $this->addPeopleOu();

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ENTRY_ALREADY_EXISTS);

        $this->moves()->handle(
            $this->renamePeopleToStaff(),
            $this->context(),
        );
    }

    public function test_it_refuses_a_new_superior_that_does_not_exist(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->moves()->handle(
            new MoveCommand(
                new Dn(self::ALICE),
                Rdn::create('cn=Alice'),
                false,
                new Dn('ou=Missing,dc=example,dc=com'),
            ),
            $this->context(),
        );
    }

    #[DataProvider('anotherNamingContextProvider')]
    public function test_it_refuses_a_move_into_another_naming_context_before_asking_whether_the_new_superior_exists(
        string $newSuperior,
        bool $isSystem,
    ): void {
        $options = TestServerOptions::unvalidatedCore();
        $options->getDatabaseConfig()->setNamingContexts([
            'dc=example,dc=com',
            'o=acme',
        ]);
        $this->writeGraph(options: $options);

        try {
            $this->moves()->handle(
                new MoveCommand(
                    new Dn(self::ALICE),
                    Rdn::create('cn=Alice'),
                    false,
                    new Dn($newSuperior),
                ),
                $isSystem ? $this->systemContext() : $this->context(),
            );
            self::fail('A move into another naming context should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::AFFECTS_MULTIPLE_DSAS,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->find(self::ALICE));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function anotherNamingContextProvider(): iterable
    {
        foreach (['client' => false, 'system' => true] as $writer => $isSystem) {
            yield "$writer: a declared context whose root is not stored" => [
                'o=acme',
                $isSystem,
            ];
            yield "$writer: beneath that root" => [
                'ou=People,o=acme',
                $isSystem,
            ];
            yield "$writer: outside every context" => [
                'o=nowhere',
                $isSystem,
            ];
            yield "$writer: the root DSE" => [
                '',
                $isSystem,
            ];
        }
    }

    public function test_it_refuses_moving_an_entry_from_outside_every_naming_context_into_one(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage(
            ...[
                ...$this->fixture(),
                new Entry(
                    new Dn('cn=Old,o=nowhere'),
                    new Attribute(
                        'cn',
                        'Old',
                    ),
                ),
            ],
        ));

        try {
            $this->moves()->handle(
                new MoveCommand(
                    new Dn('cn=Old,o=nowhere'),
                    Rdn::create('cn=Old'),
                    false,
                    new Dn('dc=example,dc=com'),
                ),
                $this->context(),
            );
            self::fail('A move from outside every naming context should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::AFFECTS_MULTIPLE_DSAS,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->find('cn=Old,o=nowhere'));
    }

    #[DataProvider('validationModeProvider')]
    public function test_a_move_into_another_naming_context_is_refused_before_the_schema_is_consulted(
        SchemaValidationMode $mode,
    ): void {
        $this->writeGraph(
            EntryFixture::inMemoryStorage(...$this->fixture()),
            TestServerOptions::validatedCore($mode),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::AFFECTS_MULTIPLE_DSAS);

        $this->moves()->handle(
            new MoveCommand(
                new Dn(self::ALICE),
                Rdn::create('entryUUID=' . self::UUID),
                false,
                new Dn('o=nowhere'),
            ),
            $this->context(),
        );
    }

    #[DataProvider('namingContextRenameProvider')]
    public function test_it_refuses_renaming_a_naming_contexts_root(
        string $newRdn,
        bool $isSystem,
    ): void {
        try {
            $this->moves()->handle(
                new MoveCommand(
                    new Dn('dc=example,dc=com'),
                    Rdn::create($newRdn),
                    true,
                    null,
                ),
                $isSystem ? $this->systemContext() : $this->context(),
            );
            self::fail('Renaming a naming context root should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->find('dc=example,dc=com'));
    }

    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function namingContextRenameProvider(): iterable
    {
        foreach (['client' => false, 'system' => true] as $writer => $isSystem) {
            yield "$writer: to another name" => [
                'dc=sample',
                $isSystem,
            ];
            yield "$writer: to a respelling of its own name" => [
                'DC=Example',
                $isSystem,
            ];
        }
    }

    public function test_it_refuses_a_target_dn_that_already_exists(): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorage(
            new Entry(
                new Dn('dc=example,dc=com'),
                new Attribute('dc', 'example'),
                new Attribute('objectClass', 'dcObject'),
            ),
            new Entry(
                new Dn(self::ALICE),
                new Attribute('objectClass', 'person'),
                new Attribute('cn', 'Alice'),
            ),
            new Entry(new Dn('cn=Alicia,dc=example,dc=com'), new Attribute('cn', 'Alicia')),
        ));

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ENTRY_ALREADY_EXISTS);

        $this->rename(self::ALICE, 'cn=Alicia');
    }

    public function test_it_refreshes_the_modify_operational_attributes(): void
    {
        $this->rename(self::ALICE, 'cn=Alicia');

        $moved = $this->find('cn=Alicia,dc=example,dc=com');
        self::assertNotNull($moved);
        self::assertNotNull($moved->get('modifyTimestamp'));
        self::assertNotNull($moved->get('modifiersName'));
    }

    public function test_a_storage_failure_propagates_carrying_its_result_code(): void
    {
        $transaction = $this->createMock(TransactionalWriteInterface::class);
        $transaction->method('atomic')
            ->willThrowException(new StorageIoException('Unable to publish the storage update.'));
        $this->writeGraph(sharedInstances: [TransactionalWriteInterface::class => $transaction]);

        self::expectException(StorageIoException::class);
        self::expectExceptionCode(ResultCode::UNAVAILABLE);

        $this->rename(self::ALICE, 'cn=Alicia');
    }

    public function test_it_is_journaled_with_the_previous_dn(): void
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

        $this->rename('cn=New,dc=example,dc=com', 'cn=Renamed');

        $records = iterator_to_array($journal->read());
        $last = end($records);
        self::assertInstanceOf(
            ChangeRecord::class,
            $last,
        );
        self::assertSame(
            ChangeType::ModRdn,
            $last->change->changeType,
        );
        self::assertSame(
            'cn=New,dc=example,dc=com',
            $last->change->previousDn?->toString(),
        );
    }

    public function test_a_renamed_container_journals_each_descendant_after_it_with_its_previous_dn(): void
    {
        $journal = $this->journaledGraph();
        foreach (['ou=Old,dc=example,dc=com', 'cn=Kid,ou=Old,dc=example,dc=com'] as $dn) {
            $this->adds()->handle(
                new AddCommand(new Entry(
                    new Dn($dn),
                    new Attribute('objectClass', 'person'),
                    new Attribute('cn', 'seed'),
                )),
                $this->context(),
            );
        }

        $this->rename('ou=Old,dc=example,dc=com', 'ou=New');

        self::assertSame(
            [
                'ou=New,dc=example,dc=com' => 'ou=Old,dc=example,dc=com',
                'cn=Kid,ou=New,dc=example,dc=com' => 'cn=kid,ou=old,dc=example,dc=com',
            ],
            $this->previousDnsJournaled($journal),
        );
    }

    public function test_a_rename_keeps_the_linked_values_its_rdn_does_not_name(): void
    {
        $this->linkedGraph(...[
            ...$this->fixture(),
            $this->linkingTo(
                'cn=Carol,dc=example,dc=com',
                self::ALICE,
            ),
        ]);

        $this->rename(
            'cn=Carol,dc=example,dc=com',
            'cn=Caroline',
        );

        self::assertSame(
            [self::ALICE],
            $this->find('cn=Caroline,dc=example,dc=com')?->get('seeAlso')?->getValues(),
        );
    }

    #[DataProvider('validationModeProvider')]
    public function test_a_new_rdn_naming_a_linked_attribute_is_refused_in_every_validation_mode(
        SchemaValidationMode $mode,
    ): void {
        $this->writeGraph(
            EntryFixture::inMemoryStorage(...$this->fixture()),
            TestServerOptions::validatedCore($mode),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NAMING_VIOLATION);

        $this->rename(
            self::ALICE,
            'seeAlso=cn=Bob\,ou=People\,dc=example\,dc=com',
            deleteOldRdn: false,
        );
    }

    public function test_dropping_an_rdn_that_named_a_linked_value_unlinks_it(): void
    {
        $this->linkedGraph(...[
            ...$this->fixture(),
            $this->linkingTo(
                self::LINKED_RDN_DN,
                'cn=Bob,ou=People,dc=example,dc=com',
            ),
        ]);

        $this->rename(
            self::LINKED_RDN_DN,
            'cn=Carol',
        );

        self::assertNull($this->find('cn=Carol,dc=example,dc=com')?->get('seeAlso'));
    }

    /**
     * Validation is opted into by the tests that assert on it, rather than applied to every fixture here.
     */
    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::unvalidatedCore();
    }

    private function rename(
        string $dn,
        string $newRdn,
        bool $deleteOldRdn = true,
    ): void {
        $this->moves()->handle(
            new MoveCommand(
                new Dn($dn),
                Rdn::create($newRdn),
                $deleteOldRdn,
                null,
            ),
            $this->context(),
        );
    }

    private function renameAliceToAlicia(): MoveCommand
    {
        return new MoveCommand(
            new Dn(self::ALICE),
            Rdn::create('cn=Alicia'),
            true,
            null,
        );
    }

    /**
     * Pins a locator answering the given entry's DN with it and every other read from the shared storage.
     */
    private function readingBackAs(Entry $stored): void
    {
        $reader = $this->createMock(ReadEntryInterface::class);
        $reader
            ->method('find')
            ->willReturnCallback(function (Dn $dn, EntryProjection $projection) use ($stored): ?Entry {
                $this->locatedDns[] = $dn->normalizedString();

                return $dn->normalizedString() === $stored->getDn()->normalizedString()
                    ? $stored
                    : $this->storage->find(
                        $dn,
                        $projection,
                    );
            });
        $reader
            ->method('exists')
            ->willReturnCallback(fn(Dn $dn): bool => $this->storage->exists($dn));

        $this->writeGraph(
            $this->storage,
            sharedInstances: [
                EntryLocator::class => new EntryLocator(
                    $reader,
                    NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]),
                ),
            ],
        );
    }

    private function aliciaLinkingToHerself(): Entry
    {
        return new Entry(
            new Dn('cn=Alicia,dc=example,dc=com'),
            new Attribute('cn', 'Alicia'),
            new Attribute('seeAlso', 'cn=Alicia,dc=example,dc=com'),
        );
    }

    /**
     * Stored straight into storage, since no write can name an entry by its entryUUID any more.
     */
    private function namedByItsEntryUuid(): Entry
    {
        return new Entry(
            new Dn(self::NAMED_BY_UUID),
            new Attribute('objectClass', 'device'),
            new Attribute('entryUUID', self::UUID),
        );
    }

    /**
     * Storage on this test's options, whose schema decides which values are kept as links.
     */
    private function linkedGraph(Entry ...$entries): void
    {
        $this->writeGraph(EntryFixture::inMemoryStorageOn(
            $this->serverOptions(),
            ...$entries,
        ));
    }

    private function linkingTo(
        string $dn,
        string $target,
    ): Entry {
        return new Entry(
            new Dn($dn),
            new Attribute('objectClass', 'person'),
            new Attribute('cn', 'Carol'),
            new Attribute('seeAlso', $target),
        );
    }

    /**
     * The shared fixture puts cn=Bob under this, but leaves the OU itself out.
     */
    private function addPeopleOu(): void
    {
        $this->adds()->handle(
            new AddCommand(new Entry(
                new Dn('ou=People,dc=example,dc=com'),
                new Attribute('ou', 'People'),
            )),
            $this->context(),
        );
    }

    private function renamePeopleToStaff(): MoveCommand
    {
        return new MoveCommand(
            new Dn('ou=People,dc=example,dc=com'),
            Rdn::create('ou=Staff'),
            true,
            null,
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

    /**
     * @return array<string, ?string> the previous DN of each ModRdn record, keyed by the DN it moved to
     */
    private function previousDnsJournaled(InMemoryChangeJournal $journal): array
    {
        $previousDns = [];

        foreach ($journal->read() as $record) {
            if ($record->change->changeType !== ChangeType::ModRdn) {
                continue;
            }

            $previousDns[$record->change->dn->toString()] = $record->change->previousDn?->toString();
        }

        return $previousDns;
    }
}
