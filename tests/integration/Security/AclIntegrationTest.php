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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ReadEntry\PreReadResponseControl;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\SearchResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\LdapAclCommand;

/**
 * End-to-end tests for RuleBasedAccessControl.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class AclIntegrationTest extends ServerTestCase
{
    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer(
            'ldap-acl',
            'tcp',
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-acl');
        parent::setUp();
    }

    public function testAnonymousSearchIsDenied(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
    }

    public function testAuthenticatedUserCanSearch(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useBaseScope(),
        );

        self::assertCount(1, $entries);
    }

    public function testAuthenticatedUserCanCompare(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $result = $this->ldapClient()->compare(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'sn',
            'Smith',
        );

        self::assertTrue($result);
    }

    public function testAuthenticatedUserAddIsDenied(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->create(Entry::fromArray(
            'cn=denied-add,dc=foo,dc=bar',
            ['cn' => 'denied-add', 'sn' => 'Denied', 'objectClass' => 'inetOrgPerson'],
        ));
    }

    public function testAuthenticatedUserDeleteIsDenied(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->delete('cn=alice,ou=people,dc=foo,dc=bar');
    }

    public function testAuthenticatedUserModifyDnIsDenied(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->rename(
            'cn=user,dc=foo,dc=bar',
            'cn=user-renamed',
            true,
        );
    }

    public function testUserCanModifyOwnEntry(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $entry = Entry::fromArray('cn=user,dc=foo,dc=bar');
        $entry->set('sn', 'UpdatedUser');
        $this->ldapClient()->update($entry);

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('sn', 'UpdatedUser'))
                ->base('cn=user,dc=foo,dc=bar')
                ->useBaseScope(),
        );

        self::assertCount(1, $results);
    }

    public function testUserCannotModifyOtherEntry(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $entry = Entry::fromArray('cn=alice,ou=people,dc=foo,dc=bar');
        $entry->set('sn', 'ShouldNotWork');
        $this->ldapClient()->update($entry);
    }

    public function testALinkCannotTellAStoredEntryTheWriterMayNotSearchFromAMissingOne(): void
    {
        $this->authenticateUser();

        try {
            self::assertSame(
                [
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                    [],
                ],
                [
                    $this->seeAlsoLinkCodeFor(LdapAclCommand::VAULTED_DN),
                    $this->seeAlsoLinkCodeFor(LdapAclCommand::UNSTORED_VAULTED_DN),
                    $this->usersSeeAlso(),
                ],
            );
        } finally {
            $this->clearUsersSeeAlso();
        }
    }

    public function testALinkToAnEntryTheWriterMaySearchIsStored(): void
    {
        $this->authenticateUser();

        try {
            $this->ldapClient()->send(Operations::modify(
                'cn=user,dc=foo,dc=bar',
                Change::add(
                    'seeAlso',
                    LdapAclCommand::DELEGATE_DN,
                ),
            ));

            self::assertSame(
                [LdapAclCommand::DELEGATE_DN],
                $this->usersSeeAlso(),
            );
        } finally {
            $this->clearUsersSeeAlso();
        }
    }

    public function testAWriterKeepsAHeldLinkToAnEntryItMayNotSearchWhileAddingAnother(): void
    {
        $this->authenticateAdmin();
        $this->ldapClient()->send(Operations::modify(
            'cn=user,dc=foo,dc=bar',
            Change::add(
                'seeAlso',
                LdapAclCommand::VAULTED_DN,
            ),
        ));

        try {
            $this->authenticateUser();
            $this->ldapClient()->send(Operations::modify(
                'cn=user,dc=foo,dc=bar',
                Change::replace(
                    'seeAlso',
                    LdapAclCommand::VAULTED_DN,
                    LdapAclCommand::DELEGATE_DN,
                ),
            ));

            self::assertEqualsCanonicalizing(
                [
                    LdapAclCommand::VAULTED_DN,
                    LdapAclCommand::DELEGATE_DN,
                ],
                $this->usersSeeAlso(),
            );
        } finally {
            $this->clearUsersSeeAlso();
        }
    }

    public function testGroupMemberCanAddEntry(): void
    {
        $this->authenticateAdmin();

        $this->ldapClient()->create(Entry::fromArray(
            'cn=acl-temp-add,dc=foo,dc=bar',
            ['cn' => 'acl-temp-add', 'sn' => 'Temp', 'objectClass' => 'inetOrgPerson'],
        ));

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'acl-temp-add'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $results);

        $this->ldapClient()->delete('cn=acl-temp-add,dc=foo,dc=bar');
    }

    public function testAnAddCannotWriteADeniedAttributeThroughItsRdnAlone(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->create(Entry::fromArray(
            'cn=acl-temp-rdn+title=director,ou=people,dc=foo,dc=bar',
            [
                'cn' => 'acl-temp-rdn',
                'sn' => 'Temp',
                'objectClass' => 'inetOrgPerson',
            ],
        ));
    }

    public function testGroupMemberCanDeleteEntry(): void
    {
        $this->authenticateAdmin();

        $this->ldapClient()->create(Entry::fromArray(
            'cn=acl-temp-delete,dc=foo,dc=bar',
            ['cn' => 'acl-temp-delete', 'sn' => 'Temp', 'objectClass' => 'inetOrgPerson'],
        ));

        $this->ldapClient()->delete('cn=acl-temp-delete,dc=foo,dc=bar');

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'acl-temp-delete'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(0, $results);
    }

    public function testGroupMemberCanModifyAnyEntry(): void
    {
        $this->authenticateAdmin();

        $entry = Entry::fromArray('cn=alice,ou=people,dc=foo,dc=bar');
        $entry->set('sn', 'AdminModified');
        $this->ldapClient()->update($entry);

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('sn', 'AdminModified'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $results);

        $revert = Entry::fromArray('cn=alice,ou=people,dc=foo,dc=bar');
        $revert->set('sn', 'Smith');
        $this->ldapClient()->update($revert);
    }

    public function testUserCannotWriteAnotherEntryPwdReset(): void
    {
        $this->authenticateUser();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $entry = Entry::fromArray('cn=alice,ou=people,dc=foo,dc=bar');
        $entry->set('pwdReset', 'TRUE');
        $this->ldapClient()->update($entry);
    }

    public function testAdminCanWriteAnotherEntryPwdReset(): void
    {
        $this->authenticateAdmin();

        $entry = Entry::fromArray('cn=alice,ou=people,dc=foo,dc=bar');
        $entry->set('pwdReset', 'TRUE');
        $this->ldapClient()->update($entry);

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope()
                ->select('pwdReset'),
        );

        self::assertSame(
            ['TRUE'],
            $results->first()?->get('pwdReset')?->getValues(),
        );

        $revert = Entry::fromArray('cn=alice,ou=people,dc=foo,dc=bar');
        $revert->reset('pwdReset');
        $this->ldapClient()->update($revert);
    }

    public function testUserCanRenameWithinAllowedSubtree(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->ldapClient()->rename(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'cn=alice-renamed',
            true,
        );

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice-renamed'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $results);

        $this->ldapClient()->rename(
            'cn=alice-renamed,ou=people,dc=foo,dc=bar',
            'cn=alice',
            true,
        );
    }

    public function testRenameIsRefusedWhenTheDestinationDnIsDenied(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->rename(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'cn=reserved',
            true,
        );
    }

    public function testRenameCannotWriteAnRdnAttributeWithoutAGrant(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        // The rename itself is permitted over ou=people, but only cn is writable there.
        $this->ldapClient()->rename(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'uid=alice-uid',
            true,
        );
    }

    public function testRenameLeavesTheEntryUntouchedWhenTheRdnAttributeIsDenied(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        try {
            $this->ldapClient()->rename(
                'cn=alice,ou=people,dc=foo,dc=bar',
                'uid=alice-uid',
                true,
            );
        } catch (OperationException) {
        }

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $results);
        self::assertNull($results->first()?->get('uid'));
    }

    public function testRenameDeletingTheOldRdnRequiresAWriteOfThatAttributeToo(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        // cn is writable here, but dropping the old RDN would delete a uid value that is not.
        $this->ldapClient()->rename(
            'uid=bob,ou=people,dc=foo,dc=bar',
            'cn=bob-renamed',
            true,
        );
    }

    public function testTheSameRenameIsAllowedWhenTheOldRdnIsKept(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->ldapClient()->rename(
            'uid=bob2,ou=people,dc=foo,dc=bar',
            'cn=bob2-renamed',
            false,
        );

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'bob2-renamed'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $results);
    }

    public function testRenameCannotUseAnAttributeOptionToEvadeAWriteDeny(): void
    {
        $this->bindDelegate();

        // RFC 4514 3 admits no options in an RDN attribute type
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_DN_SYNTAX);

        $this->ldapClient()->rename(
            'uid=bob,ou=people,dc=foo,dc=bar',
            new Rdn('userPassword;x', 'hunter2'),
            false,
        );
    }

    public function testRenameCannotUseADanglingBackslashToEscapeItsContainer(): void
    {
        $this->bindDelegate();
        $code = null;

        try {
            $this->ldapClient()->rename(
                'uid=bob,ou=people,dc=foo,dc=bar',
                new Rdn(
                    'uid',
                    'bob\\',
                ),
                true,
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::INVALID_DN_SYNTAX,
            $code,
        );
        self::assertNotNull($this->ldapClient()->read('uid=bob,ou=people,dc=foo,dc=bar'));
        self::assertNull($this->ldapClient()->read('uid=bob\\2cou=people,dc=foo,dc=bar'));
    }

    public function testAnInvalidDnSyntaxRenameDoesNotEndTheSession(): void
    {
        $this->bindDelegate();
        $code = null;

        try {
            $this->ldapClient()->rename(
                'uid=bob,ou=people,dc=foo,dc=bar',
                new Rdn('userPassword;x', 'hunter2'),
                false,
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::INVALID_DN_SYNTAX,
            $code,
        );

        // A malformed DN names one message; the connection must stay usable for the next one.
        self::assertCount(
            1,
            $this->ldapClient()->search(
                Operations::search(Filters::equal('uid', 'bob'))
                    ->base('ou=people,dc=foo,dc=bar')
                    ->useSubtreeScope(),
            ),
        );
    }

    public function testABaseAliasCannotReachAnEntryTheIdentityIsDeniedSearchOn(): void
    {
        $this->authenticateAdmin();
        $this->ldapClient()->create(Entry::fromArray('cn=hiddenref,ou=people,dc=foo,dc=bar', [
            'objectClass' => ['top', 'alias', 'extensibleObject'],
            'cn' => 'hiddenref',
            'aliasedObjectName' => LdapAclCommand::HIDDEN_DN,
        ]));

        try {
            $this->authenticateUser();
            $code = null;

            try {
                $this->ldapClient()->search(
                    Operations::search(Filters::present('objectClass'))
                        ->base('cn=hiddenref,ou=people,dc=foo,dc=bar')
                        ->useBaseScope()
                        ->setDereferenceAliases(SearchRequest::DEREF_FINDING_BASE_OBJECT),
                );
            } catch (OperationException $e) {
                $code = $e->getCode();
            }

            // Reported as missing rather than denied, so the refusal says nothing the identity could not already see.
            self::assertSame(
                ResultCode::NO_SUCH_OBJECT,
                $code,
            );
        } finally {
            $this->authenticateAdmin();
            $this->ldapClient()->delete('cn=hiddenref,ou=people,dc=foo,dc=bar');
        }
    }

    public function testAnAdministratorCanFollowTheSameBaseAlias(): void
    {
        $this->authenticateAdmin();
        $this->ldapClient()->create(Entry::fromArray('cn=adminref,ou=people,dc=foo,dc=bar', [
            'objectClass' => ['top', 'alias', 'extensibleObject'],
            'cn' => 'adminref',
            'aliasedObjectName' => LdapAclCommand::HIDDEN_DN,
        ]));

        try {
            $entries = $this->ldapClient()->search(
                Operations::search(Filters::present('objectClass'))
                    ->base('cn=adminref,ou=people,dc=foo,dc=bar')
                    ->useBaseScope()
                    ->setDereferenceAliases(SearchRequest::DEREF_FINDING_BASE_OBJECT),
            );

            self::assertSame(
                LdapAclCommand::HIDDEN_DN,
                strtolower((string) $entries->first()?->getDn()),
            );
        } finally {
            $this->ldapClient()->delete('cn=adminref,ou=people,dc=foo,dc=bar');
        }
    }

    public function testAnEvadedRenameLeavesNoCredentialOnAPasswordlessEntry(): void
    {
        $this->bindDelegate();

        try {
            $this->ldapClient()->rename(
                'uid=bob,ou=people,dc=foo,dc=bar',
                new Rdn('userPassword;x', 'hunter2'),
                false,
            );
        } catch (OperationException) {
        }

        $this->authenticateAdmin();
        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('uid', 'bob'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $results);
        self::assertNull($results->first()?->get('userPassword'));
    }

    public function testAConstructorBuiltDenyStripsTheAttributeRegardlessOfSpelling(): void
    {
        $this->authenticateAdmin();

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('uid', 'bob2'))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(1, $results);
        self::assertNull($results->first()?->get('telephoneNumber'));
    }

    public function testARuleSpelledWithAnAliasStripsTheAttributeUnderItsPrimaryName(): void
    {
        $this->authenticateAdmin();

        $delegate = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'), 'cn', 'sn')
                ->base(LdapAclCommand::DELEGATE_DN)
                ->useBaseScope(),
        )->first();

        self::assertNotNull($delegate);
        self::assertNull($delegate->get('sn'));
    }

    #[DataProvider('readDeniedGivenNameFilterProvider')]
    public function testAFilterCannotMatchThroughAReadDeniedAttributeHoweverItIsSpelled(FilterInterface $filter): void
    {
        $this->authenticateAdmin();

        self::assertSame(
            0,
            $this->countMatching($filter),
        );
    }

    /**
     * @return Generator<string, array{FilterInterface}>
     */
    public static function readDeniedGivenNameFilterProvider(): Generator
    {
        yield 'its name' => [Filters::equal('givenName', 'Zephyrine')];
        yield 'its name in another case' => [Filters::equal('GIVENNAME', 'Zephyrine')];
        yield 'its oid' => [Filters::equal('2.5.4.42', 'Zephyrine')];
        yield 'its supertype' => [Filters::equal('name', 'Zephyrine')];
        yield 'its supertype by oid' => [Filters::equal('2.5.4.41', 'Zephyrine')];
    }

    public function testASupertypeFilterStillMatchesTheEntryThroughAReadableSubtype(): void
    {
        $this->authenticateAdmin();

        self::assertSame(
            1,
            $this->countMatching(Filters::equal(
                'name',
                'Nicknamed',
            )),
        );
    }

    public function testAPagedSearchCannotMatchThroughAReadDeniedSubtype(): void
    {
        $this->authenticateAdmin();

        self::assertSame(
            [],
            $this->pagedEntries(Filters::equal(
                'name',
                'Zephyrine',
            )),
        );
    }

    public function testAPagedSearchNotReadingAReadDeniedAttributeReturnsTheEntryWithoutIt(): void
    {
        $this->authenticateAdmin();

        $entries = $this->pagedEntries(Filters::equal(
            'cn',
            'nicknamed',
        ));

        self::assertCount(
            1,
            $entries,
        );
        self::assertNull($entries[0]->get('givenName'));
    }

    public function testAFilterNotReadingAReadDeniedAttributeStillReturnsTheEntryWithoutIt(): void
    {
        $this->authenticateAdmin();

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal(
                'cn',
                'nicknamed',
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
        $entry = $results->first();

        self::assertCount(
            1,
            $results,
        );
        self::assertNotNull($entry);
        self::assertSame(
            LdapAclCommand::NICKNAMED_DN,
            $entry->getDn()->toString(),
        );
        self::assertNull($entry->get('givenName'));
    }

    #[DataProvider('attributeSelectionProvider')]
    public function testABacklinkFilterMatchesOnlyTheMembersWhoseBacklinkIsReadable(string ...$attributes): void
    {
        $this->authenticateUser();

        self::assertEqualsCanonicalizing(
            [
                'cn=alice,ou=people,dc=foo,dc=bar',
                'uid=bob,ou=people,dc=foo,dc=bar',
            ],
            $this->matchingDNs(
                Filters::equal(
                    'memberOf',
                    LdapAclCommand::QUIET_GROUP_DN,
                ),
                ...$attributes,
            ),
        );
    }

    #[DataProvider('attributeSelectionProvider')]
    public function testABaseReadCannotMatchThroughAnUnreadableBacklink(string ...$attributes): void
    {
        $this->authenticateUser();

        self::assertCount(
            0,
            $this->ldapClient()->search(
                Operations::search(
                    Filters::equal(
                        'memberOf',
                        LdapAclCommand::QUIET_GROUP_DN,
                    ),
                    ...$attributes,
                )
                    ->base(LdapAclCommand::NICKNAMED_DN)
                    ->useBaseScope(),
            ),
        );
    }

    public function testABacklinkPresenceFilterSkipsAMemberWhoseBacklinkIsUnreadable(): void
    {
        $this->authenticateUser();

        $found = $this->matchingDNs(
            Filters::present('memberOf'),
            SearchRequest::ATTRIBUTES_NONE,
        );

        self::assertNotContains(
            LdapAclCommand::NICKNAMED_DN,
            $found,
        );
        self::assertContains(
            'uid=bob,ou=people,dc=foo,dc=bar',
            $found,
        );
    }

    /**
     * @return Generator<string, list<string>>
     */
    public static function attributeSelectionProvider(): Generator
    {
        yield 'no attributes listed' => [];
        yield 'every user attribute' => [SearchRequest::ATTRIBUTES_ALL_USER];
        yield 'no attributes' => [SearchRequest::ATTRIBUTES_NONE];
        yield 'a named attribute' => ['cn'];
        yield 'every operational attribute' => [SearchRequest::ATTRIBUTES_ALL_OPERATIONAL];
    }

    public function testAReadDenyAppliesToAGroupMemberSpelledByNumericOid(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        self::assertNull($this->readSpelledTarget('description'));
    }

    public function testAReadDenyAppliesToAGroupMemberSpelledByAnAlias(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        self::assertNull($this->readSpelledTarget('title'));
    }

    public function testAReadDenyAppliesToAUniqueMemberSpelledByNumericOid(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        self::assertNull($this->readSpelledTarget('postalCode'));
    }

    public function testAUniqueMemberReadDenyStillAppliesAfterTheMemberIsRenamed(): void
    {
        $this->bindDelegate();
        $outside = $this->readSpelledTarget('l');

        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $this->ldapClient()->rename(
            LdapAclCommand::UNIQUE_RENAMEE_DN,
            'cn=unique-renamed',
        );
        $this->ldapClient()->bind(
            'cn=unique-renamed,ou=people,dc=foo,dc=bar',
            LdapAclCommand::UNIQUE_RENAMEE_PASSWORD,
        );
        $renamed = $this->readSpelledTarget('l');

        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $this->ldapClient()->rename(
            'cn=unique-renamed,ou=people,dc=foo,dc=bar',
            'cn=unique-renamee',
        );

        self::assertSame(
            ['locality-secret', null],
            [$outside, $renamed],
        );
    }

    public function testTheSpelledMemberDeniesDoNotReachAnIdentityOutsideThoseGroups(): void
    {
        $this->bindDelegate();

        self::assertSame(
            ['desc-secret', 'title-secret', 'postal-secret'],
            [
                $this->readSpelledTarget('description'),
                $this->readSpelledTarget('title'),
                $this->readSpelledTarget('postalCode'),
            ],
        );
    }

    public function testAReadDenyAppliesToAMemberOfGroupsNestedInEachOther(): void
    {
        $this->authenticateAdmin();
        $nestedBack = $this->readSpelledTarget(
            'memberOf',
            LdapAclCommand::NESTED_GROUP_DN,
        );

        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        self::assertSame(
            ['cn=nested-inner,dc=foo,dc=bar', null],
            [$nestedBack, $this->readSpelledTarget('physicalDeliveryOfficeName')],
        );
    }

    public function testANestedGroupReadDenyDoesNotReachAnIdentityOutsideItsGroups(): void
    {
        $this->bindDelegate();

        self::assertSame(
            'nested-secret',
            $this->readSpelledTarget('physicalDeliveryOfficeName'),
        );
    }

    public function testAGroupMemberNamingAnotherIdentityFromItsOwnEntryDoesNotPassOnTheGroupsRights(): void
    {
        $this->bindDelegate();
        $delegateWrites = $this->writesStaffNotes();
        $this->ldapClient()->send(Operations::modify(
            LdapAclCommand::DELEGATE_DN,
            Change::add(
                'objectClass',
                'extensibleObject',
            ),
            Change::add(
                'member',
                'cn=user,dc=foo,dc=bar',
            ),
        ));

        try {
            $this->ldapClient()->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            );
            $userWrites = $this->writesStaffNotes();
        } finally {
            $this->authenticateAdmin();
            $this->ldapClient()->send(Operations::modify(
                LdapAclCommand::DELEGATE_DN,
                Change::delete(
                    'member',
                    'cn=user,dc=foo,dc=bar',
                ),
                Change::delete(
                    'objectClass',
                    'extensibleObject',
                ),
            ));
        }

        self::assertSame(
            [true, false],
            [$delegateWrites, $userWrites],
        );
    }

    #[DataProvider('configuredSpellingProvider')]
    public function testAReadDenyAppliesWhenAConfiguredDnNamesATypeByAnAliasOrOid(string $attribute): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        self::assertNull($this->readSpelledTarget(
            $attribute,
            LdapAclCommand::CONFIGURED_SPELLING_DN,
        ));
    }

    /**
     * @return Generator<string, array{string}>
     */
    public static function configuredSpellingProvider(): Generator
    {
        yield 'the subject DN by an alias' => ['description'];
        yield 'the target DN by an OID' => ['title'];
        yield 'the target subtree by an alias' => ['street'];
        yield 'the subject subtree by an OID' => ['l'];
    }

    public function testTheConfiguredSpellingDeniesDoNotReachAnotherIdentity(): void
    {
        $this->bindDelegate();

        self::assertSame(
            ['subject-dn-secret', 'target-dn-secret', 'target-subtree-secret', 'subject-subtree-secret'],
            array_map(
                fn(string $attribute): ?string => $this->readSpelledTarget(
                    $attribute,
                    LdapAclCommand::CONFIGURED_SPELLING_DN,
                ),
                ['description', 'title', 'street', 'l'],
            ),
        );
    }

    public function testAReadAllowAppliesWhenItsGroupDnNamesATypeByAnAlias(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        self::assertSame(
            'group-dn-secret',
            $this->readSpelledTarget(
                'postalCode',
                LdapAclCommand::CONFIGURED_SPELLING_DN,
            ),
        );
    }

    public function testTheConfiguredSpellingGroupAllowDoesNotReachANonMember(): void
    {
        $this->bindDelegate();

        self::assertNull($this->readSpelledTarget(
            'postalCode',
            LdapAclCommand::CONFIGURED_SPELLING_DN,
        ));
    }

    public function testAReadAllowAppliesWhenItsGroupNamesTheMemberAttributeByOid(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        self::assertSame(
            'member-attribute-secret',
            $this->readSpelledTarget(
                'st',
                LdapAclCommand::CONFIGURED_SPELLING_DN,
            ),
        );
    }

    public function testTheMemberAttributeGroupAllowDoesNotReachANonMember(): void
    {
        $this->bindDelegate();

        self::assertNull($this->readSpelledTarget(
            'st',
            LdapAclCommand::CONFIGURED_SPELLING_DN,
        ));
    }

    public function testAnOperationDenyAppliesWhenItsConfiguredDNsNameTypesByAnAliasAndOid(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->compare(
            LdapAclCommand::CONFIGURED_SPELLING_DN,
            'sn',
            'Configured',
        );
    }

    public function testABindNamingTheManagerByAnAliasIsThePrivilegedManager(): void
    {
        $this->ldapClient()->bind(
            LdapAclCommand::MANAGER_ALIAS_DN,
            LdapAclCommand::MANAGER_PASSWORD,
        );

        self::assertSame(
            ['dn:' . ConfigDn::Manager->value, ConfigDn::Shared->value],
            [
                $this->ldapClient()->whoami(),
                $this->ldapClient()->read(ConfigDn::Shared->value)?->getDn()->toString(),
            ],
        );
    }

    public function testASearchLimitAppliesWhenItsConfiguredSubjectNamesATypeByAnAlias(): void
    {
        $this->ldapClient()->bind(
            LdapAclCommand::LIMITED_DN,
            LdapAclCommand::LIMITED_PASSWORD,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::SIZE_LIMIT_EXCEEDED);

        $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
    }

    public function testAnOperationDenyAppliesToAGroupMemberSpelledByNumericOid(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->compare(
            LdapAclCommand::SPELLED_TARGET_DN,
            'sn',
            'Target',
        );
    }

    public function testAReadDenyAppliesToAGroupMemberAddedByModifyInAnotherSpelling(): void
    {
        $this->authenticateAdmin();
        $this->ldapClient()->send(Operations::modify(
            LdapAclCommand::LATE_MEMBER_GROUP_DN,
            Change::add(
                'member',
                '2.5.4.3=user,dc=foo,dc=bar',
            ),
        ));

        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        self::assertNull($this->readSpelledTarget('street'));
    }

    public function testAnEqualityFilterOnMemberMatchesEverySpellingTheMemberWasWrittenIn(): void
    {
        $this->authenticateUser();

        $groups = $this->ldapClient()->search(
            Operations::search(Filters::and(
                Filters::equal('member', '2.5.4.3=user,dc=foo,dc=bar'),
                Filters::or(
                    Filters::equal('cn', 'blocked-oid'),
                    Filters::equal('cn', 'blocked-alias'),
                ),
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
        $entryDNs = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $groups->toArray(),
        );
        sort($entryDNs);

        self::assertSame(
            [LdapAclCommand::ALIAS_MEMBER_GROUP_DN, LdapAclCommand::OID_MEMBER_GROUP_DN],
            $entryDNs,
        );
    }

    public function testRenameAuthorizesEveryComponentOfAMultivaluedRdn(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        // cn alone is writable, so pairing it with uid must not smuggle the second component through.
        $this->ldapClient()->rename(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'cn=alice-multi+uid=alice-multi',
            false,
        );
    }

    public function testUserCannotMoveEntryToRestrictedParent(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->move(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'dc=foo,dc=bar',
        );
    }

    public function testUserPasswordHiddenFromOtherUsers(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope()
                ->setAttributes('cn', 'sn', 'userPassword'),
        );

        $alice = $results->first();
        self::assertNotNull($alice);
        self::assertNull($alice->get('userPassword'));
    }

    public function testUserPasswordHiddenFromSelf(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'user'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope()
                ->setAttributes('cn', 'userPassword'),
        );

        $user = $results->first();
        self::assertNotNull($user);
        self::assertNull($user->get('userPassword'));
    }

    public function testUserPasswordVisibleToGroupMember(): void
    {
        $this->authenticateAdmin();

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope()
                ->setAttributes('cn', 'userPassword'),
        );

        $alice = $results->first();
        self::assertNotNull($alice);
        self::assertNotNull($alice->get('userPassword'));
    }

    public function testFilteringOnAnotherUsersPasswordMatchesNothing(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        // Confirming a guessed value must not be possible when the value cannot be read.
        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('userPassword', self::alicePasswordHash()))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            0,
            $results,
        );
    }

    public function testAWithheldAttributeIsStrippedFromAResult(): void
    {
        $this->authenticateUser();

        $results = $this->ldapClient()->search(
            Operations::search(
                Filters::equal(
                    'uid',
                    'bob2',
                ),
                'employeeNumber',
            )
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            1,
            $results,
        );
        self::assertNull($results->first()?->get('employeeNumber'));
    }

    public function testAFilterOnAWithheldAttributeMatchesNothing(): void
    {
        $this->authenticateUser();

        self::assertSame(
            0,
            $this->countMatching(Filters::equal(
                'employeeNumber',
                '101',
            )),
        );
    }

    public function testNegatingAFilterOnAWithheldAttributeCannotTellACorrectGuessFromAWrongOne(): void
    {
        $this->authenticateUser();

        self::assertSame(
            $this->countMatching(Filters::not(Filters::equal(
                'employeeNumber',
                '199',
            ))),
            $this->countMatching(Filters::not(Filters::equal(
                'employeeNumber',
                '101',
            ))),
        );
    }

    public function testNegatingASupertypeAssertionMatchesEveryEntryWhenASubtypeIsWithheld(): void
    {
        $this->authenticateUser();

        self::assertSame(
            $this->countMatching(Filters::present('objectClass')),
            $this->countMatching(Filters::not(Filters::equal(
                'name',
                'QZ',
            ))),
        );
    }

    public function testNegatingASupertypeAssertionMatchesEveryEntryWhenADescendantIsConfidential(): void
    {
        $this->authenticateAdmin();

        self::assertSame(
            $this->countMatching(Filters::present('objectClass')),
            $this->countMatching(Filters::not(Filters::equal(
                'handle',
                'shadow-alice',
            ))),
        );
    }

    #[DataProvider('vlvWindowSizes')]
    public function testAVlvWindowHoldsOnlyTheEntriesTheIdentityCanSee(int $after): void
    {
        $this->authenticateUser();
        $search = Operations::search(Filters::present('objectClass'))
            ->base('ou=people,dc=foo,dc=bar')
            ->useSubtreeScope();
        $sort = new SortingControl(SortKey::ascending('cn'));
        $visible = $this->entryDNs($this->ldapClient()->search(
            $search,
            $sort,
        ));

        $response = $this->ldapClient()->sendAndReceive(
            $search,
            new VlvControl(
                before: 0,
                after: $after,
                offset: 1,
                count: 0,
            ),
            $sort,
        );
        $window = $response->getResponse();
        $vlv = $response->controls()->get(Control::OID_VLV_RESPONSE);

        self::assertInstanceOf(
            SearchResponse::class,
            $window,
        );
        self::assertInstanceOf(
            VlvResponseControl::class,
            $vlv,
        );
        self::assertNotContains(
            LdapAclCommand::HIDDEN_DN,
            $visible,
        );
        self::assertSame(
            [
                array_slice(
                    $visible,
                    0,
                    $after + 1,
                ),
                count($visible),
            ],
            [$this->entryDNs($window->getEntries()), $vlv->getCount()],
        );
    }

    /**
     * @return iterable<string, array{int}>
     */
    public static function vlvWindowSizes(): iterable
    {
        yield 'a window holding the whole list' => [100];
        yield 'a window of one entry' => [0];
    }

    public function testASortOnAWithheldAttributeDoesNotOrderTheResults(): void
    {
        $this->authenticateAdmin();
        $byAdmin = $this->bobsSortedByEmployeeNumber();

        $this->authenticateUser();
        $byUser = $this->bobsSortedByEmployeeNumber();

        self::assertSame(
            [
                [
                    'bob2',
                    'bob',
                ],
                [
                    'bob',
                    'bob2',
                ],
            ],
            [
                $byAdmin,
                $byUser,
            ],
        );
    }

    public function testAVlvTypedownOnAWithheldKeyTargetsTheStartOfTheList(): void
    {
        $this->authenticateAdmin();
        $byAdmin = $this->bobsTypedownTo('200');

        $this->authenticateUser();
        $byUser = $this->bobsTypedownTo('200');

        self::assertSame(
            [
                [2, ResultCode::SUCCESS, ['bob']],
                [1, ResultCode::SUCCESS, ['bob', 'bob2']],
            ],
            [
                $byAdmin,
                $byUser,
            ],
        );
    }

    public function testASortResponseDoesNotRevealThatItsKeyIsWithheld(): void
    {
        $this->authenticateAdmin();
        $byAdmin = $this->sortResultOnEmployeeNumber();

        $this->authenticateUser();
        $byUser = $this->sortResultOnEmployeeNumber();

        self::assertSame(
            [
                ResultCode::UNWILLING_TO_PERFORM,
                ResultCode::UNWILLING_TO_PERFORM,
            ],
            [
                $byAdmin,
                $byUser,
            ],
        );
    }

    public function testAVlvTypedownReadsAKeyValueTheIdentityCannotReadAsAbsent(): void
    {
        $this->authenticateUser();

        $response = $this->ldapClient()->sendAndReceive(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            new VlvControl(
                before: 0,
                after: 0,
                assertion: 'E',
            ),
            new SortingControl(SortKey::ascending('sn')),
        );
        $window = $response->getResponse();

        self::assertInstanceOf(
            SearchResponse::class,
            $window,
        );
        self::assertSame(
            [LdapAclCommand::DELEGATE_DN],
            $this->entryDNs($window->getEntries()),
        );
    }

    /**
     * @param callable(string): FilterInterface $assertion
     */
    #[DataProvider('filterDeniedAssertionProvider')]
    public function testNegatingAFilterDeniedAssertionCannotTellACorrectGuessFromAWrongOne(
        callable $assertion,
        string $matching,
        string $notMatching,
    ): void {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        // uid=bob2 alone holds telephoneNumber, and cn=user may neither read nor filter on it.
        self::assertSame(
            $this->countMatching(Filters::not($assertion($notMatching))),
            $this->countMatching(Filters::not($assertion($matching))),
            'A correct guess must return the same entries as a wrong one.',
        );
    }

    /**
     * @return Generator<string, array{callable(string): FilterInterface, string, string}>
     */
    public static function filterDeniedAssertionProvider(): Generator
    {
        yield 'equality' => [
            static fn(string $value): FilterInterface => Filters::equal(
                'telephoneNumber',
                $value,
            ),
            '555-0100',
            '555-9999',
        ];

        yield 'substring' => [
            static fn(string $value): FilterInterface => Filters::startsWith(
                'telephoneNumber',
                $value,
            ),
            '555-01',
            '555-02',
        ];

        yield 'greater or equal' => [
            static fn(string $value): FilterInterface => Filters::gte(
                'telephoneNumber',
                $value,
            ),
            '555-0100',
            '999-9999',
        ];

        yield 'less or equal' => [
            static fn(string $value): FilterInterface => Filters::lte(
                'telephoneNumber',
                $value,
            ),
            '555-0100',
            '111-1111',
        ];

        yield 'approximate' => [
            static fn(string $value): FilterInterface => Filters::approximate(
                'telephoneNumber',
                $value,
            ),
            '555-0100',
            '555-9999',
        ];

        yield 'extensible match' => [
            static fn(string $value): FilterInterface => Filters::extensible(
                'telephoneNumber',
                $value,
                'caseIgnoreMatch',
            ),
            '555-0100',
            '555-9999',
        ];
    }

    public function testNegatingThePresenceOfAFilterDeniedAttributeSinglesOutNobody(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        self::assertSame(
            $this->countMatching(Filters::present('objectClass')),
            $this->countMatching(Filters::not(Filters::present('telephoneNumber'))),
            'A withheld attribute is absent everywhere, so negating its presence matches every visible entry.',
        );
    }

    public function testFilteringOnAFilterDeniedAttributeMatchesNothing(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        self::assertSame(
            0,
            $this->countMatching(Filters::equal('telephoneNumber', '555-0100')),
        );
    }

    /**
     * A withheld branch folds away rather than taking the whole disjunction with it.
     */
    public function testADisjunctionKeepsTheBranchThatDoesNotNameAFilterDeniedAttribute(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $readableBranch = $this->countMatching(Filters::equal('cn', 'bob2'));
        $disjunction = $this->countMatching(Filters::or(
            Filters::equal('cn', 'bob2'),
            Filters::equal('telephoneNumber', '555-0100'),
        ));

        self::assertGreaterThan(
            0,
            $readableBranch,
        );
        self::assertSame(
            $readableBranch,
            $disjunction,
        );
    }

    public function testAnExtensibleMatchNamingNoAttributeIsRefused(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        try {
            $this->ldapClient()->search(
                Operations::search(Filters::extensible(null, '555-0100', 'caseIgnoreMatch'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
            );
            self::fail('Expected the search to be refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INAPPROPRIATE_MATCHING,
                $e->getCode(),
            );
        }
    }

    public function testFilteringOnAPasswordPrefixMatchesNothing(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        // Substrings would otherwise recover the value one character at a time.
        $results = $this->ldapClient()->search(
            Operations::search(Filters::startsWith('userPassword', substr(self::alicePasswordHash(), 0, 6)))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            0,
            $results,
        );
    }

    public function testFilteringOnAPasswordMatchesForAGrantedSubject(): void
    {
        $this->authenticateAdmin();

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('userPassword', self::alicePasswordHash()))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            1,
            $results,
        );
        self::assertSame(
            'cn=alice,ou=people,dc=foo,dc=bar',
            $results->first()?->getDn()->toString(),
        );
    }

    public function testPagingAfterARebindThatChangesWhatTheFilterCanMatchIsRefused(): void
    {
        $search = Operations::search(Filters::present('userPassword'))
            ->base('dc=foo,dc=bar')
            ->useSubtreeScope()
            ->setAttributes('cn');

        $this->authenticateAdmin();
        self::assertGreaterThan(
            1,
            count($this->ldapClient()->search($search)),
            'The granted identity must see more than one page worth, or the test proves nothing.',
        );

        $paging = $this->ldapClient()->paging($search, 1);
        self::assertCount(
            1,
            $paging->getEntries(),
        );

        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OPERATIONS_ERROR);

        $paging->getEntries();
    }

    public function testADisjunctionKeepsTheBranchThatIsNotWithheld(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $results = $this->ldapClient()->search(
            Operations::search(Filters::or(
                Filters::equal('cn', 'alice'),
                Filters::equal('userPassword', self::alicePasswordHash()),
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            1,
            $results,
        );
    }

    public function testComparingAConfidentialAttributeIsFalse(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        // No attribute rule denies secretCode, so this reaches the confidential gate rather than an access error.
        self::assertFalse($this->ldapClient()->compare(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'secretCode',
            LdapAclCommand::SECRET_CODE,
        ));
    }

    public function testComparingAConfidentialAttributeUnderAFalseAssertionAnswersAssertionFailed(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ASSERTION_FAILED);

        $this->ldapClient()->compare(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'secretCode',
            LdapAclCommand::SECRET_CODE,
            Controls::assertion(Filters::equal('cn', 'nope')),
        );
    }

    public function testComparingAConfidentialAttributeUnderATrueAssertionIsFalse(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        self::assertFalse($this->ldapClient()->compare(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'secretCode',
            LdapAclCommand::SECRET_CODE,
            Controls::assertion(Filters::equal('cn', 'alice')),
        ));
    }

    public function testComparingAnotherUsersPasswordIsDenied(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->compare(
            'cn=alice,ou=people,dc=foo,dc=bar',
            'userPassword',
            self::alicePasswordHash(),
        );
    }

    /**
     * Authenticating by Compare is not supported, so the password is never comparable and policy cannot be bypassed.
     */
    public function testComparingYourOwnPasswordIsDenied(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->compare(
            'cn=user,dc=foo,dc=bar',
            'userPassword',
            '12345',
        );
    }

    public function testACustomConfidentialAttributeIsHiddenWithoutAGrant(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope()
                ->setAttributes('cn', 'secretCode'),
        );

        $alice = $results->first();
        self::assertNotNull($alice);
        self::assertNull($alice->get('secretCode'));
    }

    public function testFilteringOnACustomConfidentialAttributeMatchesNothing(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('secretCode', LdapAclCommand::SECRET_CODE))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            0,
            $results,
        );
    }

    public function testFilteringOnACustomConfidentialAttributePrefixMatchesNothing(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        // secretCode declares a SUBSTR rule, so only the confidential rewrite can be keeping this from matching.
        $results = $this->ldapClient()->search(
            Operations::search(Filters::startsWith(
                'secretCode',
                substr(LdapAclCommand::SECRET_CODE, 0, 4),
            ))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertCount(
            0,
            $results,
        );
    }

    public function testAGrantDoesNotExtendToOtherConfidentialAttributes(): void
    {
        $this->authenticateAdmin();

        // The group is granted userPassword by name, which must not carry over to secretCode.
        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'alice'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope()
                ->setAttributes('cn', 'secretCode'),
        );

        $alice = $results->first();
        self::assertNotNull($alice);
        self::assertNull($alice->get('secretCode'));
    }

    public function testAnAssertionCannotProbeAnEntryTheIdentityCannotSearch(): void
    {
        $this->bindHidden();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->send(
            Operations::modify(
                LdapAclCommand::HIDDEN_DN,
                Change::replace(
                    'description',
                    'asserted',
                ),
            ),
            Controls::assertion(Filters::equal(
                'sn',
                'Hidden',
            )),
        );
    }

    public function testTheSameModifySucceedsWithoutTheAssertion(): void
    {
        $this->bindHidden();

        $this->ldapClient()->send(Operations::modify(
            LdapAclCommand::HIDDEN_DN,
            Change::replace(
                'description',
                'unasserted',
            ),
        ));

        $this->authenticateAdmin();
        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'hidden'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertSame(
            'unasserted',
            $results->first()?->get('description')?->firstValue(),
        );
    }

    public function testAnAdministratorCanStillAssertOnTheSameEntry(): void
    {
        $this->authenticateAdmin();

        $this->ldapClient()->send(
            Operations::modify(
                LdapAclCommand::HIDDEN_DN,
                Change::replace(
                    'description',
                    'admin-asserted',
                ),
            ),
            Controls::assertion(Filters::equal(
                'sn',
                'Hidden',
            )),
        );

        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'hidden'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        self::assertSame(
            'admin-asserted',
            $results->first()?->get('description')?->firstValue(),
        );
    }

    public function testANonCriticalPreReadOnAnUnreadableTargetIsOmittedAndTheWriteStands(): void
    {
        $this->bindHidden();

        $response = $this->ldapClient()->send(
            Operations::modify(
                LdapAclCommand::HIDDEN_DN,
                Change::replace(
                    'description',
                    'preread-probe',
                ),
            ),
            Controls::preRead(),
        );

        self::assertNull($response?->controls()->get(Control::OID_PRE_READ));

        $this->authenticateAdmin();
        $results = $this->ldapClient()->search(
            Operations::search(Filters::equal('cn', 'hidden'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );
        self::assertSame(
            'preread-probe',
            $results->first()?->get('description')?->firstValue(),
        );
    }

    public function testACriticalPreReadOnAnUnreadableTargetFailsTheOperation(): void
    {
        $this->bindHidden();
        $preRead = Controls::preRead();
        $preRead->setCriticality(true);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->send(
            Operations::modify(
                LdapAclCommand::HIDDEN_DN,
                Change::replace(
                    'description',
                    'preread-critical',
                ),
            ),
            $preRead,
        );
    }

    public function testPreReadIsPermittedForAnIdentityThatCanSearchTheTarget(): void
    {
        $this->authenticateAdmin();

        $response = $this->ldapClient()->send(
            Operations::modify(
                LdapAclCommand::HIDDEN_DN,
                Change::replace(
                    'description',
                    'admin-preread',
                ),
            ),
            Controls::preRead('cn'),
        );

        $preRead = $response?->controls()->get(Control::OID_PRE_READ);
        self::assertInstanceOf(
            PreReadResponseControl::class,
            $preRead,
        );
        self::assertSame(
            ['hidden'],
            $preRead->getEntry()->get('cn')?->getValues(),
        );
    }

    public function testPasswordModifyDoesNotRevealWhetherAForbiddenTargetExists(): void
    {
        $this->ldapClient()->bind('cn=user,dc=foo,dc=bar', '12345');

        $missing = $this->passwordModifyCodeFor('cn=ghost,ou=people,dc=foo,dc=bar');
        $existing = $this->passwordModifyCodeFor('cn=alice,ou=people,dc=foo,dc=bar');

        self::assertSame(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            $missing,
        );
        self::assertSame(
            $existing,
            $missing,
            'A forbidden target must answer the same whether or not it exists.',
        );
    }

    public function testPasswordModifyStillReportsAMissingTargetToAnAuthorizedIdentity(): void
    {
        $this->authenticateAdmin();

        self::assertSame(
            ResultCode::NO_SUCH_OBJECT,
            $this->passwordModifyCodeFor('cn=ghost,ou=people,dc=foo,dc=bar'),
        );
    }

    public function testCompareOnNameSupertypeAnswersFalseWhenMatchingSubtypeIsDeniedRead(): void
    {
        $this->authenticateUser();

        self::assertFalse($this->ldapClient()->compare(
            LdapAclCommand::NICKNAMED_DN,
            'name',
            'Zephyrine',
        ));
    }

    public function testSearchAndCompareOnDistinguishedNameRespectReadDenyOnMember(): void
    {
        $memberDn = 'cn=alice,ou=people,dc=foo,dc=bar';
        $groupDn = LdapAclCommand::PRIVATE_MEMBERS_GROUP_DN;
        $this->authenticateAdmin();
        $this->ldapClient()->create(Entry::fromArray(
            $groupDn,
            [
                'objectClass' => ['top', 'groupOfNames'],
                'cn' => 'private-members',
                'member' => $memberDn,
            ],
        ));

        try {
            $this->authenticateUser();

            self::assertNotContains(
                $groupDn,
                $this->matchingDNs(
                    Filters::equal(
                        'distinguishedName',
                        $memberDn,
                    ),
                    'cn',
                ),
            );
            self::assertFalse($this->ldapClient()->compare(
                $groupDn,
                'distinguishedName',
                $memberDn,
            ));
        } finally {
            $this->authenticateAdmin();
            $this->ldapClient()->delete($groupDn);
        }
    }

    private function seeAlsoLinkCodeFor(string $dn): int
    {
        try {
            $this->ldapClient()->send(Operations::modify(
                'cn=user,dc=foo,dc=bar',
                Change::add(
                    'seeAlso',
                    $dn,
                ),
            ));
        } catch (OperationException $e) {
            return $e->getCode();
        }

        self::fail('Expected an OperationException was not thrown.');
    }

    /**
     * The links cn=user holds, as an administrator reads them.
     *
     * @return list<string>
     */
    private function usersSeeAlso(): array
    {
        $this->authenticateAdmin();

        return array_values($this->ldapClient()->read(
            'cn=user,dc=foo,dc=bar',
            ['seeAlso'],
        )?->get('seeAlso')?->getValues() ?? []);
    }

    private function clearUsersSeeAlso(): void
    {
        $this->authenticateAdmin();
        $this->ldapClient()->send(Operations::modify(
            'cn=user,dc=foo,dc=bar',
            Change::replace('seeAlso'),
        ));
    }

    private function passwordModifyCodeFor(string $dn): int
    {
        try {
            $this->ldapClient()->send(Operations::passwordModify(
                $dn,
                'irrelevant',
                'newpass123',
            ));
        } catch (OperationException $e) {
            return $e->getCode();
        }

        self::fail('Expected an OperationException was not thrown.');
    }

    private function bindDelegate(): void
    {
        $this->ldapClient()->bind(
            LdapAclCommand::DELEGATE_DN,
            LdapAclCommand::DELEGATE_PASSWORD,
        );
    }

    private function bindHidden(): void
    {
        $this->ldapClient()->bind(
            LdapAclCommand::HIDDEN_DN,
            LdapAclCommand::HIDDEN_PASSWORD,
        );
    }

    private function readSpelledTarget(
        string $attribute,
        string $dn = LdapAclCommand::SPELLED_TARGET_DN,
    ): ?string {
        $entry = $this->ldapClient()->search(
            Operations::search(
                Filters::present('objectClass'),
                $attribute,
            )
                ->base($dn)
                ->useBaseScope(),
        )->first();

        self::assertNotNull($entry);

        return $entry->get($attribute)?->firstValue();
    }

    private function writesStaffNotes(): bool
    {
        try {
            $this->ldapClient()->send(Operations::modify(
                LdapAclCommand::STAFF_NOTES_DN,
                Change::replace(
                    'description',
                    'changed',
                ),
            ));
        } catch (OperationException $e) {
            if ($e->getCode() !== ResultCode::INSUFFICIENT_ACCESS_RIGHTS) {
                throw $e;
            }

            return false;
        }

        return true;
    }

    private static function alicePasswordHash(): string
    {
        return '{SHA}' . base64_encode(sha1('alicepass', true));
    }

    private function countMatching(FilterInterface $filter): int
    {
        return count($this->ldapClient()->search(
            Operations::search($filter)
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        )->toArray());
    }

    /**
     * @return list<string>
     */
    private function bobsSortedByEmployeeNumber(): array
    {
        $uids = [];
        $entries = $this->ldapClient()->search(
            Operations::search(
                Filters::startsWith(
                    'uid',
                    'bob',
                ),
                'uid',
            )
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
            // The key names an ordering rule because the attribute declares none.
            Controls::sort(SortKey::ascending(
                'employeeNumber',
                'caseIgnoreOrderingMatch',
            )),
        );

        foreach ($entries as $entry) {
            $uids[] = (string) $entry->get('uid')?->firstValue();
        }

        return $uids;
    }

    /**
     * The sort result for employeeNumber, an attribute that declares no ordering rule.
     */
    private function sortResultOnEmployeeNumber(): ?int
    {
        $response = $this->ldapClient()->sendAndReceive(
            Operations::search(Filters::startsWith(
                'uid',
                'bob',
            ))
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
            Controls::sort(SortKey::ascending('employeeNumber')),
        );
        $sort = $response->controls()->get(Control::OID_SORTING_RESPONSE);

        return $sort instanceof SortingResponseControl
            ? $sort->getResult()
            : null;
    }

    /**
     * @return array{?int, ?int, list<string>}
     */
    private function bobsTypedownTo(string $employeeNumber): array
    {
        $response = $this->ldapClient()->sendAndReceive(
            Operations::search(
                Filters::startsWith(
                    'uid',
                    'bob',
                ),
                'uid',
            )
                ->base('ou=people,dc=foo,dc=bar')
                ->useSubtreeScope(),
            new VlvControl(
                before: 0,
                after: 1,
                assertion: $employeeNumber,
            ),
            Controls::sort(SortKey::ascending(
                'employeeNumber',
                'caseIgnoreOrderingMatch',
            )),
        );
        $window = $response->getResponse();
        $vlv = $response->controls()->get(Control::OID_VLV_RESPONSE);
        $sort = $response->controls()->get(Control::OID_SORTING_RESPONSE);
        self::assertInstanceOf(
            SearchResponse::class,
            $window,
        );

        return [
            $vlv instanceof VlvResponseControl ? $vlv->getOffset() : null,
            $sort instanceof SortingResponseControl ? $sort->getResult() : null,
            array_values(array_map(
                static fn(Entry $entry): string => (string) $entry->get('uid')?->firstValue(),
                $window->getEntries()->toArray(),
            )),
        ];
    }

    /**
     * @return list<string>
     */
    private function entryDNs(Entries $entries): array
    {
        return array_values(array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $entries->toArray(),
        ));
    }

    /**
     * @return list<string>
     */
    private function matchingDNs(
        FilterInterface $filter,
        string ...$attributes,
    ): array {
        $entryDNs = [];
        $entries = $this->ldapClient()->search(
            Operations::search(
                $filter,
                ...$attributes,
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        foreach ($entries as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }

        return $entryDNs;
    }

    /**
     * @return list<Entry>
     */
    private function pagedEntries(FilterInterface $filter): array
    {
        $paging = $this->ldapClient()->paging(
            Operations::search($filter)
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            2,
        );
        $entries = [];

        while ($paging->hasEntries()) {
            array_push(
                $entries,
                ...$paging->getEntries()->toArray(),
            );
        }

        return $entries;
    }
}
