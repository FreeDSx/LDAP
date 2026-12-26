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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Concern\Query;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;

/**
 * The server side sort control (RFC 2891): the order it produces, and how it answers a sort it cannot perform.
 */
trait SortControlTestsTrait
{
    public function test_a_sorted_search_counts_only_visible_entries_toward_its_size_limit(): void
    {
        $this->seedHiddenSortEntries();
        $request = Operations::search(Filters::equal(
            'sn',
            'Seeded',
        ))
            ->base('ou=people,dc=foo,dc=bar')
            ->useSingleLevelScope();
        $sort = (new SortingControl(SortKey::ascending('cn')))->setCriticality(true);

        $entries = $this->ldapClient()->search(
            $request->sizeLimit(2),
            $sort,
        );
        self::assertSame(
            [
                'cn=seed-1,ou=people,dc=foo,dc=bar',
                'cn=seed-2,ou=people,dc=foo,dc=bar',
            ],
            $this->entryDNsInOrder($entries->toArray()),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::SIZE_LIMIT_EXCEEDED);
        $this->ldapClient()->search(
            $request->sizeLimit(1),
            $sort,
        );
    }

    public function testACriticalSortThatCannotBePerformedFailsTheSearch(): void
    {
        $this->authenticateUser();

        try {
            $this->ldapClient()->search(
                Operations::search(Filters::present('objectClass'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
                (new SortingControl(SortKey::ascending('bogusAttr')))->setCriticality(true),
            );
            self::fail('The critical sort should have failed the search.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                $e->getCode(),
            );
        }
    }

    public function testACriticalSortThatCannotBePerformedFailsAPagedSearch(): void
    {
        $this->authenticateUser();

        $paging = $this->ldapClient()
            ->paging(
                Operations::search(Filters::present('objectClass'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
                2,
            )
            ->useControls((new SortingControl(SortKey::ascending('bogusAttr')))->setCriticality(true));

        try {
            $entries = $paging->getEntries();
            self::fail(sprintf(
                'The critical sort should have failed the paged search, got %d entries.',
                count($entries),
            ));
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                $e->getCode(),
            );
        }
    }

    public function testAPagedSearchCannotDropItsSortBetweenPages(): void
    {
        $this->authenticateUser();

        $search = Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
        $paging = $this->ldapClient()
            ->sendAndReceive(
                $search,
                new PagingControl(
                    2,
                    '',
                ),
                new SortingControl(SortKey::ascending('cn')),
            )
            ->controls()
            ->get(Control::OID_PAGING);
        self::assertInstanceOf(
            PagingControl::class,
            $paging,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OPERATIONS_ERROR);

        $this->ldapClient()->sendAndReceive(
            $search,
            new PagingControl(
                2,
                $paging->getCookie(),
            ),
        );
    }

    public function testANonCriticalSortThatCannotBePerformedStillReturnsPagedEntries(): void
    {
        $this->authenticateUser();

        $paging = $this->ldapClient()
            ->paging(
                Operations::search(Filters::present('objectClass'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
                2,
            )
            ->useControls(new SortingControl(SortKey::ascending('bogusAttr')));

        self::assertCount(
            2,
            $paging->getEntries(),
        );
    }

    public function testANonCriticalSortThatCannotBePerformedStillReturnsEntries(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending('bogusAttr')),
        );

        self::assertCount(
            8,
            $entries,
        );
    }

    public function testANonCriticalSortThatCannotBePerformedReturnsTheEntriesUnsorted(): void
    {
        $this->authenticateUser();
        $unsorted = $this->entryDNsInOrder($this->ldapClient()->search($this->threeSeededPeople())->toArray());

        $response = $this->ldapClient()->send(
            $this->threeSeededPeople(),
            $this->sortThatCannotBePerformed(),
        );
        $result = $response?->getResponse();
        $sortResponse = $response?->controls()->get(Control::OID_SORTING_RESPONSE);

        self::assertInstanceOf(
            SearchResponse::class,
            $result,
        );
        self::assertSame(
            $unsorted,
            $this->entryDNsInOrder($result->getEntries()->toArray()),
        );
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortResponse,
        );
        self::assertSame(
            ResultCode::NO_SUCH_ATTRIBUTE,
            $sortResponse->getResult(),
        );
    }

    public function testANonCriticalPagedSortThatCannotBePerformedReturnsTheEntriesUnsorted(): void
    {
        $this->authenticateUser();
        $unsorted = $this->entryDNsInOrder($this->ldapClient()->search($this->threeSeededPeople())->toArray());

        $paging = $this->ldapClient()
            ->paging(
                $this->threeSeededPeople(),
                2,
            )
            ->useControls($this->sortThatCannotBePerformed());
        $paged = [];

        while ($paging->hasEntries()) {
            array_push(
                $paged,
                ...$this->entryDNsInOrder($paging->getEntries()->toArray()),
            );
        }

        self::assertSame(
            $unsorted,
            $paged,
        );
    }

    public function testARepeatedSortKeyAttributeIsRefusedInTheSortResult(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->send(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(
                SortKey::ascending('sn'),
                SortKey::descending('sn'),
            ),
        );

        $sortResponse = $response?->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortResponse,
        );
        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $sortResponse->getResult(),
        );
    }

    public function testASortKeyOnAWithheldAttributeDoesNotOrderByItsHiddenValue(): void
    {
        $this->authenticateAdmin();
        // Distinct passwords, created in an order unrelated to how their hashes sort.
        $passwords = ['sort-leak-1' => 'mango', 'sort-leak-2' => 'apple', 'sort-leak-3' => 'cherry'];
        foreach ($passwords as $cn => $password) {
            $this->ldapClient()->create(Entry::fromArray("cn={$cn},ou=people,dc=foo,dc=bar", [
                'objectClass' => ['inetOrgPerson'],
                'cn' => [$cn],
                'sn' => ['SortLeakProbe'],
                'userPassword' => ['{SHA}' . base64_encode(sha1($password, true))],
            ]));
        }

        $this->authenticateUser();
        $order = function (bool $descending): array {
            $entries = $this->ldapClient()->search(
                Operations::search(Filters::equal('sn', 'SortLeakProbe'), 'cn', 'userPassword')
                    ->base('ou=people,dc=foo,dc=bar')
                    ->useSubtreeScope(),
                new SortingControl(new SortKey('userPassword', $descending)),
            );
            $cns = [];
            $visible = 0;
            foreach ($entries as $entry) {
                $cns[] = $entry->get('cn')?->firstValue();
                $visible += $entry->get('userPassword') === null ? 0 : 1;
            }

            return ['cns' => $cns, 'visible' => $visible];
        };

        $ascending = $order(false);
        $descending = $order(true);

        $this->authenticateAdmin();
        foreach (array_keys($passwords) as $cn) {
            $this->ldapClient()->delete("cn={$cn},ou=people,dc=foo,dc=bar");
        }

        // The withheld key has no effect, so reversing it cannot reorder the result.
        self::assertSame(
            $ascending['cns'],
            $descending['cns'],
        );
        self::assertSame(
            0,
            $ascending['visible'],
        );
    }

    public function testSortControlAscendingOrdersResults(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('sn'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending('sn')),
        );

        $sns = array_map(
            static fn(Entry $e): string => $e->get('sn')?->getValues()[0] ?? '',
            $entries->toArray(),
        );

        // Seed: cn=user and cn=admin (sn=Admin), cn=alice (sn=Smith). Admin < Smith ascending.
        self::assertSame(
            ['Admin', 'Admin', 'Smith'],
            $sns,
        );
    }

    public function testSortControlDescendingOrdersResults(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('sn'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::descending('sn')),
        );

        $sns = array_map(
            static fn(Entry $e): string => $e->get('sn')?->getValues()[0] ?? '',
            $entries->toArray(),
        );

        // Seed: cn=user and cn=admin (sn=Admin), cn=alice (sn=Smith). Smith > Admin descending.
        self::assertSame(
            ['Smith', 'Admin', 'Admin'],
            $sns,
        );
    }

    public function testSortControlOrdersByAKeySpelledWithAnAlias(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('sn'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::descending('surname')),
        );

        $sns = array_map(
            static fn(Entry $e): string => $e->get('sn')?->getValues()[0] ?? '',
            $entries->toArray(),
        );

        self::assertSame(
            ['Smith', 'Admin', 'Admin'],
            $sns,
        );
    }

    public function testSortControlOrdersAnIntegerAttributeNumerically(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('uidNumber'), 'uidNumber')
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::descending(
                'uidNumber',
                'integerOrderingMatch',
            )),
        );

        $values = array_map(
            static fn(Entry $e): string => $e->get('uidNumber')?->firstValue() ?? '',
            $entries->toArray(),
        );

        // Stored as 99 then 100, and ordered as text, '99' would come first.
        self::assertSame(
            ['100', '99'],
            $values,
        );
    }

    /**
     * RFC 2891 §1.1: the rule the key names decides the order, not the one the attribute declares.
     */
    public function testSortControlHonorsTheRequestedOrderingRule(): void
    {
        $this->authenticateUser();

        self::assertSame(
            ['10', '9'],
            $this->sortedDescriptions(SortKey::descending(
                'description',
                'integerOrderingMatch',
            )),
        );
    }

    public function testSortControlOrdersAnIntegerTypeWithNoOrderingRuleNumerically(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->send(
            Operations::search(
                Filters::present('uidNumber'),
                'uidNumber',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::descending('uidNumber')),
        );
        $result = $response?->getResponse();
        $sortResponse = $response?->controls()->get(Control::OID_SORTING_RESPONSE);

        self::assertInstanceOf(
            SearchResponse::class,
            $result,
        );
        self::assertSame(
            ['100', '99'],
            array_map(
                static fn(Entry $entry): string => $entry->get('uidNumber')?->firstValue() ?? '',
                $result->getEntries()->toArray(),
            ),
        );
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortResponse,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $sortResponse->getResult(),
        );
    }

    public function testSortControlRefusesAKeyWithOptions(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->send(
            Operations::search(
                Filters::present('uidNumber;x-tag'),
                SearchRequest::ATTRIBUTES_NONE,
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending('uidNumber;x-tag')),
        );
        $sortResponse = $response?->controls()->get(Control::OID_SORTING_RESPONSE);

        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortResponse,
        );
        self::assertSame(
            [ResultCode::NO_SUCH_ATTRIBUTE, 'uidNumber;x-tag'],
            [
                $sortResponse->getResult(),
                $sortResponse->getAttribute(),
            ],
        );
    }

    public function testSortControlRefusesATypeWithNoOrderingRule(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->send(
            Operations::search(
                Filters::present('description'),
                'description',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending('description')),
        );

        $sortResponse = $response?->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortResponse,
        );
        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $sortResponse->getResult(),
        );
    }

    /**
     * RFC 2891 §2: success promises the requested order, so a rule the stored order cannot provide is refused.
     */
    public function testSortControlRefusesARuleTheStoredOrderCannotProvide(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->send(
            Operations::search(Filters::present('uidNumber'), 'uidNumber')
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending(
                'uidNumber',
                'caseIgnoreOrderingMatch',
            )),
        );

        $sortResponse = $response?->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortResponse,
        );
        self::assertSame(
            ResultCode::INAPPROPRIATE_MATCHING,
            $sortResponse->getResult(),
        );
    }

    public function testSortControlRefusesADerivedAttribute(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->send(
            Operations::search(
                Filters::present('objectClass'),
                'entryDN',
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending(
                'entryDN',
                'distinguishedNameMatch',
            )),
        );

        $sortResponse = $response?->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortResponse,
        );
        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $sortResponse->getResult(),
        );
    }

    public function testSortControlOrdersByTheDNsALinkedAttributeNames(): void
    {
        $this->seedLinkedSortEntries();

        try {
            self::assertSame(
                [
                    ['g2', 'g3', 'g1'],
                    ['g1', 'g3', 'g2'],
                ],
                [
                    $this->linkedSortOrder(
                        'groupOfNames',
                        SortKey::ascending(
                            'member',
                            'distinguishedNameMatch',
                        ),
                    ),
                    $this->linkedSortOrder(
                        'groupOfNames',
                        SortKey::descending(
                            'member',
                            'distinguishedNameMatch',
                        ),
                    ),
                ],
            );
        } finally {
            $this->removeLinkedSortEntries();
        }
    }

    public function testSortControlOrdersByTheDNsOfTheEntriesNamingABacklink(): void
    {
        $this->seedLinkedSortEntries();

        try {
            self::assertSame(
                [
                    ['m3', 'm1', 'm2', 'm4'],
                    ['m4', 'm2', 'm1', 'm3'],
                ],
                [
                    $this->linkedSortOrder(
                        'person',
                        SortKey::ascending(
                            'memberOf',
                            'distinguishedNameMatch',
                        ),
                    ),
                    $this->linkedSortOrder(
                        'person',
                        SortKey::descending(
                            'memberOf',
                            'distinguishedNameMatch',
                        ),
                    ),
                ],
            );
        } finally {
            $this->removeLinkedSortEntries();
        }
    }

    public function testSortControlOrdersARangedAttributeByEveryValue(): void
    {
        $this->seedLinkedSortEntries();

        try {
            self::assertSame(
                [
                    ['g2', 'g3', 'g1'],
                    ['g1', 'g3', 'g2'],
                ],
                [
                    $this->linkedSortOrder(
                        'groupOfNames',
                        SortKey::ascending(
                            'member',
                            'distinguishedNameMatch',
                        ),
                        'member;range=0-0',
                    ),
                    $this->linkedSortOrder(
                        'groupOfNames',
                        SortKey::descending(
                            'member',
                            'distinguishedNameMatch',
                        ),
                        'member;range=0-0',
                    ),
                ],
            );
        } finally {
            $this->removeLinkedSortEntries();
        }
    }

    public function testSortControlOrdersAnAbsentUidBeforeAnEmptyOne(): void
    {
        $this->seedLinkedSortEntries();

        try {
            self::assertSame(
                [
                    ['u1', 'u2', 'u3'],
                    ['u3', 'u2', 'u1'],
                ],
                [
                    $this->linkedSortOrder(
                        'groupOfUniqueNames',
                        SortKey::ascending(
                            'uniqueMember',
                            'uniqueMemberMatch',
                        ),
                    ),
                    $this->linkedSortOrder(
                        'groupOfUniqueNames',
                        SortKey::descending(
                            'uniqueMember',
                            'uniqueMemberMatch',
                        ),
                    ),
                ],
            );
        } finally {
            $this->removeLinkedSortEntries();
        }
    }

    public function testSortControlPlacesMissingAttributeLastWhenAscending(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('cn'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::ascending('sn')),
        )->toArray();

        // More than one seed entry lacks 'sn', so assert the ordering rather than which of them sorts last.
        self::assertNull($entries[count($entries) - 1]->get('sn'));
        self::assertNotNull($entries[0]->get('sn'));
    }

    public function testSortControlPlacesMissingAttributeFirstWhenDescending(): void
    {
        $this->authenticateUser();

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('cn'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl(SortKey::descending('sn')),
        )->toArray();

        // More than one seed entry lacks 'sn', so assert the ordering rather than which of them sorts first.
        self::assertNull($entries[0]->get('sn'));
        self::assertNotNull($entries[count($entries) - 1]->get('sn'));
    }

    /**
     * The description values the seed carries, in the order the sort key put them.
     *
     * @return list<string>
     */
    private function sortedDescriptions(SortKey $sortKey): array
    {
        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('description'), 'description')
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new SortingControl($sortKey),
        );

        return array_values(array_map(
            static fn(Entry $entry): string => $entry->get('description')?->firstValue() ?? '',
            $entries->toArray(),
        ));
    }

    private function threeSeededPeople(): SearchRequest
    {
        return Operations::search(
            Filters::or(
                Filters::equal(
                    'cn',
                    'user',
                ),
                Filters::equal(
                    'cn',
                    'admin',
                ),
                Filters::equal(
                    'cn',
                    'alice',
                ),
            ),
            'sn',
        )
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope();
    }

    /**
     * People and groups created in an order that differs from the one their member values sort in, some holding more
     * than one; cn=m4 is in no group.
     */
    private function seedLinkedSortEntries(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'ou=linkedsort,dc=foo,dc=bar',
                ['objectClass' => 'organizationalUnit', 'ou' => 'linkedsort'],
            ));

            foreach (['m3', 'm2', 'm1', 'm4'] as $person) {
                $admin->create(Entry::fromArray(
                    "cn=$person,ou=linkedsort,dc=foo,dc=bar",
                    ['objectClass' => 'person', 'cn' => $person, 'sn' => $person],
                ));
            }
            foreach ([
                'g1' => ['cn=m3,ou=linkedsort,dc=foo,dc=bar'],
                'g2' => ['ou=linkedsort,dc=foo,dc=bar', 'cn=m1,ou=linkedsort,dc=foo,dc=bar'],
                'g3' => ['cn=m2,ou=linkedsort,dc=foo,dc=bar', 'cn=m3,ou=linkedsort,dc=foo,dc=bar'],
            ] as $group => $members) {
                $admin->create(Entry::fromArray(
                    "cn=$group,ou=linkedsort,dc=foo,dc=bar",
                    ['objectClass' => 'groupOfNames', 'cn' => $group, 'member' => $members],
                ));
            }
            foreach (['u2' => "#''B", 'u1' => '', 'u3' => "#'0'B"] as $group => $uid) {
                $admin->create(Entry::fromArray(
                    "cn=$group,ou=linkedsort,dc=foo,dc=bar",
                    ['objectClass' => 'groupOfUniqueNames', 'cn' => $group, 'uniqueMember' => "cn=m1,ou=linkedsort,dc=foo,dc=bar$uid"],
                ));
            }
        });
    }

    private function removeLinkedSortEntries(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            foreach (['g1', 'g2', 'g3', 'u1', 'u2', 'u3', 'm1', 'm2', 'm3', 'm4'] as $cn) {
                $admin->delete("cn=$cn,ou=linkedsort,dc=foo,dc=bar");
            }
            $admin->delete('ou=linkedsort,dc=foo,dc=bar');
        });
    }

    /**
     * The cn of each entry of the class under the fixture, in the order a successful sort put them.
     *
     * @return list<string>
     */
    private function linkedSortOrder(
        string $objectClass,
        SortKey $sortKey,
        string ...$alsoRequested,
    ): array {
        $response = $this->ldapClient()->send(
            Operations::search(
                Filters::equal(
                    'objectClass',
                    $objectClass,
                ),
                'cn',
                ...$alsoRequested,
            )
                ->base('ou=linkedsort,dc=foo,dc=bar')
                ->useSingleLevelScope(),
            new SortingControl($sortKey),
        );
        $sortResponse = $response?->controls()->get(Control::OID_SORTING_RESPONSE);
        $search = $response?->getResponse();

        self::assertInstanceOf(
            SortingResponseControl::class,
            $sortResponse,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $sortResponse->getResult(),
        );
        self::assertInstanceOf(
            SearchResponse::class,
            $search,
        );

        return array_values(array_map(
            static fn(Entry $entry): string => $entry->get('cn')?->firstValue() ?? '',
            $search->getEntries()->toArray(),
        ));
    }

    private function seedHiddenSortEntries(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...static::storageExtraArgs(),
                '--seed-entries=2',
                '--slow-hidden-entries=1',
            ],
        );
        $this->asAdmin(static function (LdapClient $admin): void {
            foreach (['entry-a', 'entry-b', 'entry-c'] as $cn) {
                $admin->create(Entry::fromArray(
                    "cn={$cn},ou=people,dc=foo,dc=bar",
                    [
                        'objectClass' => 'inetOrgPerson',
                        'cn' => $cn,
                        'sn' => 'Seeded',
                    ],
                ));
            }
        });
    }

    private function sortThatCannotBePerformed(): SortingControl
    {
        return new SortingControl(
            SortKey::descending('sn'),
            SortKey::ascending('bogusAttr'),
        );
    }

    /**
     * @param array<Entry> $entries
     *
     * @return list<string>
     */
    private function entryDNsInOrder(array $entries): array
    {
        return array_values(array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $entries,
        ));
    }
}
