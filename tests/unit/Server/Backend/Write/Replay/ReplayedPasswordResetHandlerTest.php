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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Replay;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayedPasswordResetHandler;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteRequestInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_map;
use function array_values;

final class ReplayedPasswordResetHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const LOCKED_AT = '20261210000000Z';

    private InMemoryStorage $storage;

    private ?WriteRequestInterface $handled = null;

    private ReplayedPasswordResetHandler $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage(
            Entry::fromArray(
                'dc=foo,dc=bar',
                [
                    'objectClass' => ['domain'],
                    'dc' => ['foo'],
                ],
            ),
            Entry::fromArray(
                self::USER_DN,
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['user'],
                    'sn' => ['User'],
                    'userPassword' => ['{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ='],
                    'freeDSxPasswordPolicy' => [ConfigDn::ManagerPolicy->value],
                    'pwdAccountLockedTime' => [self::LOCKED_AT],
                ],
            ),
        );
        $graph = $this->containerFor(
            $this->storage,
            TestServerOptions::defaults()->setManagerPassword('{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ='),
        );
        $graph->get(ConfigContextInitializer::class)->initialize();
        $graph->get(SeededEntryInitializer::class)->initialize();
        $this->storeWith(
            ConfigDn::Manager,
            'pwdAccountLockedTime',
            self::LOCKED_AT,
        );

        $writes = $this->createMock(WriteHandlerInterface::class);
        $writes
            ->method('handle')
            ->willReturnCallback(function (WriteRequestInterface $request): void {
                $this->handled = $request;
            });
        $this->subject = new ReplayedPasswordResetHandler(
            $graph->get(ReadBackendInterface::class),
            $writes,
            $graph->get(PasswordPolicyResolver::class),
            new PasswordChangeRecorder(FrozenClock::fromString('2026-12-10 12:00:00')),
        );
    }

    public function test_a_new_password_for_a_seeded_entry_is_recorded_as_a_reset_lifting_its_lockout(): void
    {
        $handled = $this->handle(new UpdateCommand(
            ConfigDn::Manager->dn(),
            [Change::replace(
                'userPassword',
                'a-new-secret',
            )],
        ));

        self::assertInstanceOf(
            UpdateCommand::class,
            $handled,
        );
        self::assertSame(
            ['pwdChangedTime', 'pwdAccountLockedTime'],
            self::namesOf($handled->systemChanges),
        );
    }

    public function test_a_new_password_for_a_registered_node_is_recorded_as_a_reset_lifting_its_lockout(): void
    {
        $this->storage->store(self::node()
            ->set(
                'entryUUID',
                'f5ddc0f1-0000-4000-8000-000000000009',
            )
            ->set(
                'pwdAccountLockedTime',
                self::LOCKED_AT,
            ));

        $handled = $this->handle(new UpdateCommand(
            new Dn(self::NODE_DN),
            [Change::replace(
                'userPassword',
                'a-new-secret',
            )],
        ));

        self::assertInstanceOf(
            UpdateCommand::class,
            $handled,
        );
        self::assertSame(
            ['pwdChangedTime', 'pwdAccountLockedTime'],
            self::namesOf($handled->systemChanges),
        );
    }

    public function test_a_node_registered_with_a_password_records_when_it_was_set(): void
    {
        $handled = $this->handle(new AddCommand(self::node()));

        self::assertInstanceOf(
            AddCommand::class,
            $handled,
        );
        self::assertSame(
            ['pwdChangedTime'],
            self::namesOf($handled->systemChanges),
        );
    }

    #[DataProvider('unrecordedAddProvider')]
    public function test_an_add_that_registers_no_password_passes_through_unchanged(Entry $entry): void
    {
        $request = new AddCommand($entry);

        self::assertSame(
            $request,
            $this->handle($request),
        );
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function unrecordedAddProvider(): iterable
    {
        yield 'a node with no password' => [self::node()->reset('userPassword')];
        yield 'an entry that is no node' => [Entry::fromArray(
            'cn=new,dc=foo,dc=bar',
            ['userPassword' => ['secret']],
        )];
    }

    public function test_a_new_password_for_an_entry_the_server_does_not_seed_passes_through_unchanged(): void
    {
        $request = new UpdateCommand(
            new Dn(self::USER_DN),
            [Change::replace(
                'userPassword',
                'a-new-secret',
            )],
        );

        self::assertSame(
            $request,
            $this->handle($request),
        );
    }

    public function test_a_write_other_than_a_modify_passes_through_unchanged(): void
    {
        $request = new DeleteCommand(ConfigDn::Manager->dn());

        self::assertSame(
            $request,
            $this->handle($request),
        );
    }

    /**
     * @return iterable<string, array{Change}>
     */
    public static function noNewPasswordProvider(): iterable
    {
        yield 'a delete of the password' => [Change::delete('userPassword')];
        yield 'a replace with no password' => [Change::reset('userPassword')];
        yield 'a change to another attribute' => [Change::replace(
            'description',
            'not a password',
        )];
    }

    #[DataProvider('noNewPasswordProvider')]
    public function test_a_change_that_sets_no_new_password_passes_through_unchanged(Change $change): void
    {
        $request = new UpdateCommand(
            ConfigDn::Manager->dn(),
            [$change],
        );

        self::assertSame(
            $request,
            $this->handle($request),
        );
    }

    public function test_a_seeded_entry_other_than_the_manager_passes_through_while_the_default_policy_is_missing(): void
    {
        $this->storeWith(
            ConfigDn::Password,
            PasswordSection::DEFAULT_POLICY,
            ConfigDn::DefaultPasswordPolicy->value,
        );
        $request = new UpdateCommand(
            ConfigDn::Limits->dn(),
            [Change::replace(
                'userPassword',
                'a-new-secret',
            )],
        );

        self::assertSame(
            $request,
            $this->handle($request),
        );
    }

    /**
     * @param array<Change> $changes
     * @return list<string>
     */
    private static function namesOf(array $changes): array
    {
        return array_values(array_map(
            static fn(Change $change): string => $change->getAttribute()->getName(),
            $changes,
        ));
    }

    private static function node(): Entry
    {
        return Entry::fromArray(
            self::NODE_DN,
            [
                'objectClass' => ['freeDSxNode'],
                'cn' => ['edge1'],
                'freeDSxNodeRole' => ['read-only'],
                'userPassword' => ['a-node-secret'],
            ],
        );
    }

    private function handle(WriteRequestInterface $request): ?WriteRequestInterface
    {
        $this->subject->handle(
            $request,
            new WriteContext(
                BindToken::fromDn('cn=system'),
                new ControlBag(),
            ),
        );

        return $this->handled;
    }

    private function storeWith(
        ConfigDn $dn,
        string $attribute,
        string $value,
    ): void {
        $entry = $this->storage->find($dn->dn()->normalize());
        self::assertNotNull($entry);

        $this->storage->store($entry->set(
            $attribute,
            $value,
        ));
    }
}
