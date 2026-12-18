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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBase;
use FreeDSx\Ldap\Sync\Provider\Source\SyncBaseLocator;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SyncBaseLocatorTest extends TestCase
{
    use ServerContainerTrait;

    private const BASE = 'dc=example,dc=com';

    private const PEOPLE = 'ou=people,dc=example,dc=com';

    private const ALICE = 'cn=alice,ou=people,dc=example,dc=com';

    private const BOB = 'cn=bob,ou=people,dc=example,dc=com';

    private const ALIAS = 'cn=alias,dc=example,dc=com';

    private const OUTER_ALIAS = 'cn=outer,dc=example,dc=com';

    private InMemoryStorage $storage;

    private SyncBaseLocator $subject;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage(
            Entry::fromArray(
                self::BASE,
                [
                    'objectClass' => ['top', 'domain'],
                    'dc' => 'example',
                ],
            ),
            Entry::fromArray(
                self::PEOPLE,
                [
                    'objectClass' => ['top', 'organizationalUnit'],
                    'ou' => 'people',
                ],
            ),
            $this->person('alice'),
            $this->person('bob'),
            $this->alias(
                self::ALIAS,
                self::ALICE,
            ),
            $this->alias(
                self::OUTER_ALIAS,
                self::ALIAS,
            ),
        );
        $this->subject = new SyncBaseLocator(
            $this->storage,
            new AliasResolver($this->storage),
            new EntryLocator(
                $this->storage,
                $this->fromContainer(NamingContextRegistry::class),
            ),
        );
    }

    public function test_a_base_that_is_still_there_is_unchanged(): void
    {
        $base = $this->anchorAt(self::ALICE);

        self::assertTrue($this->subject->isUnchanged($base));
    }

    public function test_a_modified_base_is_unchanged(): void
    {
        $base = $this->anchorAt(self::ALICE);

        $alice = $this->storage->find(new Dn(self::ALICE)) ?? self::fail('The base is missing.');
        $alice->set(
            'sn',
            'Modified',
        );
        $this->storage->store($alice);

        self::assertTrue($this->subject->isUnchanged($base));
    }

    public function test_a_deleted_base_is_changed(): void
    {
        $base = $this->anchorAt(self::ALICE);

        $this->storage->remove(new Dn(self::ALICE));

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_a_renamed_base_is_changed(): void
    {
        $base = $this->anchorAt(self::ALICE);

        $this->storage->renameSubtree(
            new Dn(self::ALICE),
            new Dn('cn=renamed,' . self::PEOPLE),
        );

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_a_base_moved_by_the_rename_of_its_parent_is_changed(): void
    {
        $base = $this->anchorAt(self::ALICE);

        $this->storage->renameSubtree(
            new Dn(self::PEOPLE),
            new Dn('ou=staff,' . self::BASE),
        );

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_a_base_replaced_by_another_entry_at_its_name_is_changed(): void
    {
        $base = $this->anchorAt(self::ALICE);

        $this->storage->remove(new Dn(self::ALICE));
        $this->storage->store($this->person(
            'alice',
            'ffffffff-ffff-4fff-8fff-ffffffffffff',
        ));

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_an_alias_base_left_on_its_target_is_unchanged(): void
    {
        $base = $this->anchorThroughAlias(self::ALIAS);

        self::assertTrue($this->subject->isUnchanged($base));
    }

    public function test_a_retargeted_alias_base_is_changed(): void
    {
        $base = $this->anchorThroughAlias(self::ALIAS);

        $this->retarget(
            self::ALIAS,
            self::BOB,
        );

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_a_retargeted_alias_in_the_middle_of_a_chain_is_changed(): void
    {
        $base = $this->anchorThroughAlias(self::OUTER_ALIAS);

        $this->retarget(
            self::ALIAS,
            self::BOB,
        );

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_a_deleted_alias_base_is_changed(): void
    {
        $base = $this->anchorThroughAlias(self::ALIAS);

        $this->storage->remove(new Dn(self::ALIAS));

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_an_alias_base_replaced_by_an_entry_is_changed(): void
    {
        $base = $this->anchorThroughAlias(self::ALIAS);

        $this->storage->remove(new Dn(self::ALIAS));
        $this->storage->store(EntryFixture::withUuid(Entry::fromArray(
            self::ALIAS,
            [
                'objectClass' => ['top', 'person'],
                'cn' => 'alias',
                'sn' => 'Alias',
            ],
        )));

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_an_alias_base_left_dangling_is_changed(): void
    {
        $base = $this->anchorThroughAlias(self::ALIAS);

        $this->storage->remove(new Dn(self::ALICE));

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_a_base_that_becomes_an_alias_is_changed(): void
    {
        $base = $this->subject->anchor(
            $this->request(self::BOB)->setDereferenceAliases(SearchRequest::DEREF_FINDING_BASE_OBJECT),
            new Dn(self::BOB),
        );

        $this->storage->store($this->alias(
            self::BOB,
            self::ALICE,
        ));

        self::assertFalse($this->subject->isUnchanged($base));
    }

    public function test_an_alias_base_synced_without_dereferencing_ignores_a_retarget(): void
    {
        $base = $this->anchorAt(self::ALIAS);

        $this->retarget(
            self::ALIAS,
            self::BOB,
        );

        self::assertTrue($this->subject->isUnchanged($base));
    }

    public function test_the_root_base_is_never_changed(): void
    {
        $base = $this->anchorAt('');

        self::assertFalse($base->isAnchored());
        self::assertTrue($this->subject->isUnchanged($base));
    }

    public function test_anchoring_a_missing_base_answers_no_such_object(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->anchorAt('cn=nobody,' . self::PEOPLE);
    }

    public function test_anchoring_through_an_alias_retargeted_since_it_was_followed_answers_refresh_required(): void
    {
        $this->retarget(
            self::ALIAS,
            self::BOB,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::SYNCHRONIZATION_REFRESH_REQUIRED);

        $this->subject->anchor(
            $this->request(self::ALICE)->setDereferenceAliases(SearchRequest::DEREF_FINDING_BASE_OBJECT),
            new Dn(self::ALIAS),
        );
    }

    private function anchorAt(string $dn): SyncBase
    {
        return $this->subject->anchor(
            $this->request($dn),
            new Dn($dn),
        );
    }

    private function anchorThroughAlias(string $alias): SyncBase
    {
        return $this->subject->anchor(
            $this->request(self::ALICE)->setDereferenceAliases(SearchRequest::DEREF_FINDING_BASE_OBJECT),
            new Dn($alias),
        );
    }

    private function request(string $base): SearchRequest
    {
        return (new SearchRequest(Filters::present('objectClass')))
            ->base($base)
            ->useBaseScope();
    }

    private function retarget(
        string $alias,
        string $target,
    ): void {
        $this->storage->store($this->alias(
            $alias,
            $target,
        ));
    }

    private function person(
        string $name,
        ?string $uuid = null,
    ): Entry {
        $entry = Entry::fromArray(
            "cn=$name," . self::PEOPLE,
            [
                'objectClass' => ['top', 'person'],
                'cn' => $name,
                'sn' => $name,
            ],
        );

        if ($uuid !== null) {
            $entry->set(
                'entryUUID',
                $uuid,
            );
        }

        return EntryFixture::withUuid($entry);
    }

    private function alias(
        string $dn,
        string $target,
    ): Entry {
        return EntryFixture::withUuid(Entry::fromArray(
            $dn,
            [
                'objectClass' => ['top', 'alias', 'extensibleObject'],
                'cn' => (new Dn($dn))->getRdn()->getValue(),
                'aliasedObjectName' => $target,
            ],
        ));
    }
}
