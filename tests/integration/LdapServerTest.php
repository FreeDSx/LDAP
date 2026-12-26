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

namespace Tests\Integration\FreeDSx\Ldap;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use Closure;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\Response\CompareResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\GeneratedEntry;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Protocol\EncodedFieldsControl;
use Tests\Support\FreeDSx\Ldap\Protocol\ResponseSentAsRequest;
use Tests\Support\FreeDSx\Ldap\Protocol\TrailingComponentRequest;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Throwable;

final class LdapServerTest extends ServerTestCase
{
    use RawClientQueueTrait;

    /**
     * The supertype arm is one the index cannot answer, so every candidate reaches the evaluator the limit counts.
     */
    private const PHP_EVALUATED_FILTER = '(&(employeeNumber=*)(name=*))';

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer('ldap-server', 'tcp');
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    public function testItCanBind(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testItRejectsBindWithIncorrectCredentials(): void
    {
        $this->expectException(BindException::class);

        $this->ldapClient()->bind(
            'cn=fake,dc=foo,dc=bar',
            'also-fake',
        );
    }

    public function testABindByANameSeveralEntriesShareIsRefusedAsInvalidCredentialsEvenWithOnesPassword(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--seed=' . __DIR__ . '/../resources/seed/ambiguous-uid-seed.ldif'],
        );

        $this->expectExceptionObject(new BindException(
            'Invalid credentials.',
            ResultCode::INVALID_CREDENTIALS,
        ));

        $this->ldapClient()->bind(
            'dup',
            'dup1-pw',
        );
    }

    public function testItPerformsAnAdd(): void
    {
        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            'cn=added,dc=foo,dc=bar',
            ['cn' => 'added', 'sn' => 'Test', 'objectClass' => 'inetOrgPerson'],
        )));

        $result = $this->ldapClient()->read('cn=added,dc=foo,dc=bar');
        $this->assertNotNull($result);
        $this->assertSame(
            'Test',
            $result->get('sn')?->firstValue(),
        );
    }

    public function testItPerformsDelete(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=todelete,dc=foo,dc=bar',
                ['cn' => 'todelete', 'sn' => 'Delete', 'objectClass' => 'inetOrgPerson'],
            ));
            $admin->delete('cn=todelete,dc=foo,dc=bar');
        });

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_OBJECT);
        $this->ldapClient()->readOrFail('cn=todelete,dc=foo,dc=bar');
    }

    public function testItPerformsModify(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=tomodify,dc=foo,dc=bar',
                [
                    'cn' => 'tomodify',
                    'sn' => 'Before',
                    'mail' => 'before@example.com',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));

            $changes = Entry::fromArray('cn=tomodify,dc=foo,dc=bar', []);
            $changes->set('sn', 'After');
            $changes->add('mail', 'added@example.com');
            $admin->update($changes);
        });

        $result = $this->ldapClient()->read('cn=tomodify,dc=foo,dc=bar');
        $this->assertNotNull($result);
        $this->assertSame(
            'After',
            $result->get('sn')?->firstValue(),
        );
        $this->assertContains(
            'added@example.com',
            $result->get('mail')?->getValues() ?? [],
        );
    }

    public function testItPerformsSearches(): void
    {
        $this->authenticateUser();

        $result = $this->ldapClient()->read('cn=user,dc=foo,dc=bar');
        $this->assertNotNull($result);
        $this->assertSame(
            'cn=user,dc=foo,dc=bar',
            $result->getDn()->toString(),
        );
    }

    public function testItCanPerformCompare(): void
    {
        $this->authenticateUser();

        $this->assertTrue(
            $this->ldapClient()->compare(
                'cn=user,dc=foo,dc=bar',
                'cn',
                'user',
            ),
        );
    }

    public function testItCanModifyDn(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=tomove,dc=foo,dc=bar',
                ['cn' => 'tomove', 'sn' => 'Move', 'objectClass' => 'inetOrgPerson'],
            ));
            $admin->rename(
                'cn=tomove,dc=foo,dc=bar',
                'cn=moved',
                true,
            );
        });

        $result = $this->ldapClient()->read('cn=moved,dc=foo,dc=bar');
        $this->assertNotNull($result);
        $this->assertSame(
            'cn=moved,dc=foo,dc=bar',
            $result->getDn()->toString(),
        );
    }

    public function testAnAddOutsideEveryNamingContextIsRefusedAsUnwillingToPerform(): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->create(Entry::fromArray(
                'cn=stray,o=nowhere',
                [
                    'cn' => 'stray',
                    'sn' => 'Stray',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $this->fail('An entry outside every naming context should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }
    }

    public function testAMoveIntoAnotherNamingContextAffectsMultipleDsasAndLeavesTheEntry(): void
    {
        $this->asAdmin(static function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=staying,dc=foo,dc=bar',
                [
                    'cn' => 'staying',
                    'sn' => 'Stay',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
        });
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->move(
                'cn=staying,dc=foo,dc=bar',
                'dc=other,dc=test',
            );
            $this->fail('A move into another naming context should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                [
                    ResultCode::AFFECTS_MULTIPLE_DSAS,
                    'cn=staying,dc=foo,dc=bar',
                    null,
                ],
                [
                    $e->getCode(),
                    $this->ldapClient()->read('cn=staying,dc=foo,dc=bar')?->getDn()->toString(),
                    $this->ldapClient()->read('cn=staying,dc=other,dc=test'),
                ],
            );
        }
    }

    public function testAMoveBeneathTheRootDseAffectsMultipleDsasAndLeavesTheEntry(): void
    {
        $this->asAdmin(static function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=rooted,dc=foo,dc=bar',
                [
                    'cn' => 'rooted',
                    'sn' => 'Root',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
        });
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->move(
                'cn=rooted,dc=foo,dc=bar',
                '',
            );
            $this->fail('A move beneath the root DSE should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                [
                    ResultCode::AFFECTS_MULTIPLE_DSAS,
                    'cn=rooted,dc=foo,dc=bar',
                ],
                [
                    $e->getCode(),
                    $this->ldapClient()->read('cn=rooted,dc=foo,dc=bar')?->getDn()->toString(),
                ],
            );
        }
    }

    public function testAnAdministratorCanAddTheRootOfADeclaredNamingContext(): void
    {
        $this->asAdmin(static function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'o=added',
                [
                    'o' => 'added',
                    'objectClass' => 'organization',
                ],
            ));
        });

        $this->assertSame(
            'o=added',
            $this->ldapClient()->read('o=added')?->getDn()->toString(),
        );
    }

    public function testAnAdministratorCanDeleteTheRootOfANamingContextOnceItHoldsNothing(): void
    {
        $this->createServerProcess('tcp');
        $this->asAdmin(static function (LdapClient $admin): void {
            $admin->create(self::addedRoot());
            $admin->delete('o=added');
        });

        try {
            $this->ldapClient()->sendAndReceive(Operations::read('o=added'));
            $this->fail('The deleted root should no longer be found.');
        } catch (OperationException $e) {
            $this->assertSame(
                [
                    ResultCode::NO_SUCH_OBJECT,
                    true,
                ],
                [
                    $e->getCode(),
                    $this->ldapClient()
                        ->read(
                            '',
                            ['namingContexts'],
                        )
                        ?->get('namingContexts')
                        ?->has('o=added'),
                ],
            );
        }

        $this->asAdmin(static function (LdapClient $admin): void {
            $admin->create(self::addedRoot());
        });
        $this->assertSame(
            'o=added',
            $this->ldapClient()->read('o=added')?->getDn()->toString(),
        );
    }

    public function testDeletingTheRootOfANamingContextThatStillHoldsEntriesIsRefused(): void
    {
        $this->authenticateAdmin();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NOT_ALLOWED_ON_NON_LEAF);

        $this->ldapClient()->delete('dc=foo,dc=bar');
    }

    public function testAnIdentityWithoutWriteRightsCannotDeleteTheRootOfANamingContext(): void
    {
        $this->createServerProcess('tcp');
        $this->asAdmin(static function (LdapClient $admin): void {
            $admin->create(self::addedRoot());
        });

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->delete('o=added');
    }

    public function testItCanRetrieveTheRootDSE(): void
    {
        $rootDse = $this->ldapClient()->read('', ['*', '+']);

        $this->assertNotNull($rootDse);
        $this->assertSame(
            [
                'objectClass' => [
                    'top',
                ],
                'namingContexts' => [
                    'dc=foo,dc=bar',
                    'dc=other,dc=test',
                    'o=added',
                ],
                'subschemaSubentry' => [
                    'cn=Subschema',
                ],
                'supportedControl' => [
                    '1.2.840.113556.1.4.319',
                    '1.2.840.113556.1.4.473',
                    '2.16.840.1.113730.3.4.9',
                    '1.3.6.1.4.1.4203.666.5.12',
                    '2.16.840.1.113730.3.4.18',
                    '2.16.840.1.113730.3.4.2',
                    '1.3.6.1.1.12',
                    '1.3.6.1.1.13.1',
                    '1.3.6.1.1.13.2',
                    '1.2.840.113556.1.4.805',
                    '1.3.6.1.4.1.4203.1.10.1',
                    '1.3.6.1.4.1.42.2.27.8.5.1',
                    '1.3.6.1.4.1.4203.1.9.1.1',
                ],
                'supportedExtension' => [
                    '1.3.6.1.4.1.4203.1.11.3',
                    '1.3.6.1.4.1.4203.1.11.1',
                    '1.3.6.1.1.8',
                    '1.3.6.1.4.1.66207.1.1.1',
                    '1.3.6.1.4.1.1466.20037',
                ],
                'supportedFeatures' => [
                    '1.3.6.1.4.1.4203.1.5.1',
                    '1.3.6.1.4.1.4203.1.5.3',
                ],
                'supportedLDAPVersion' => [
                    '3',
                ],
                'vendorName' => [
                    'FreeDSx',
                ],
            ],
            $rootDse->toArray(),
        );
    }

    public function testTheRootDseReturnsItsOperationalAttributesForThePlusSelector(): void
    {
        $rootDse = $this->ldapClient()->read('', ['+']);

        $this->assertNotNull($rootDse);
        $this->assertSame(
            [
                'namingContexts',
                'subschemaSubentry',
                'supportedControl',
                'supportedExtension',
                'supportedFeatures',
                'supportedLDAPVersion',
                'vendorName',
            ],
            array_keys($rootDse->toArray()),
        );
    }

    public function testABareRootDseReadReturnsOnlyItsUserAttributes(): void
    {
        foreach ([[], ['*']] as $selectors) {
            $rootDse = $this->ldapClient()->read('', $selectors);

            $this->assertNotNull($rootDse);
            $this->assertSame(
                ['objectClass'],
                array_keys($rootDse->toArray()),
            );
        }
    }

    public function testTheRootDseReturnsNoAttributesForTheNoAttributesSelector(): void
    {
        $rootDse = $this->ldapClient()->read('', ['1.1']);

        $this->assertNotNull($rootDse);
        $this->assertSame(
            [],
            $rootDse->toArray(),
        );
    }

    public function testASearchWithholdsOperationalAttributesUnlessTheyAreAsked(): void
    {
        $this->authenticateUser();
        $dn = 'cn=user,dc=foo,dc=bar';

        $this->assertSame(
            ['entryUUID'],
            $this->attributeNamesOf($dn, ['entryUUID']),
        );

        foreach ([[], ['*']] as $selectors) {
            $names = $this->attributeNamesOf($dn, $selectors);

            $this->assertContains('cn', $names);
            $this->assertNotContains('entryUUID', $names);
            $this->assertNotContains('createTimestamp', $names);
        }
    }

    public function testTheStarSelectorAlsoReturnsAnOperationalAttributeNamedAlongsideIt(): void
    {
        $this->authenticateUser();

        $names = $this->attributeNamesOf(
            'cn=user,dc=foo,dc=bar',
            ['*', 'entryUUID'],
        );

        $this->assertContains('cn', $names);
        $this->assertContains('entryUUID', $names);
        $this->assertNotContains('createTimestamp', $names);
    }

    public function testTheRootDseAdvertisesThePasswordPolicyControl(): void
    {
        $rootDse = $this->ldapClient()->read('', ['supportedControl']);

        $this->assertNotNull($rootDse);
        $this->assertContains(
            Control::OID_PWD_POLICY,
            $rootDse->get('supportedControl')?->getValues() ?? [],
        );
    }

    public function testTheSubschemaPublishesTheSameTimestampsOnEveryConnection(): void
    {
        $this->authenticateUser();
        $first = $this->ldapClient()->read(
            'cn=Subschema',
            ['createTimestamp', 'modifyTimestamp'],
        );

        $otherClient = $this->buildClient('tcp');
        $otherClient->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $second = $otherClient->read(
            'cn=Subschema',
            ['modifyTimestamp'],
        );
        $otherClient->unbind();

        $timestamp = $first?->get('modifyTimestamp')?->firstValue();

        self::assertNotNull($timestamp);
        self::assertMatchesRegularExpression(
            '/^\d{14}Z$/',
            $timestamp,
        );
        self::assertSame(
            $timestamp,
            $first?->get('createTimestamp')?->firstValue(),
        );
        self::assertSame(
            $timestamp,
            $second?->get('modifyTimestamp')?->firstValue(),
        );
    }

    public function testTheSubschemaPublishesNoMatchingRuleUse(): void
    {
        $this->authenticateUser();

        $entry = $this->ldapClient()->read(
            'cn=Subschema',
            ['+'],
        );

        self::assertNotNull($entry);
        self::assertNotNull($entry->get('matchingRules'));
        self::assertNull($entry->get('matchingRuleUse'));
    }

    public function testGoverningStructureRuleIsARecognizedReadOnlyType(): void
    {
        $this->authenticateUser();

        $subschema = $this->ldapClient()->read(
            'cn=Subschema',
            ['attributeTypes'],
        );
        self::assertNotEmpty(array_filter(
            $subschema?->get('attributeTypes')?->getValues() ?? [],
            static fn(string $definition): bool => str_contains($definition, "NAME 'governingStructureRule'"),
        ));

        self::assertFalse($this->ldapClient()->compare(
            'cn=user,dc=foo,dc=bar',
            'governingStructureRule',
            '1',
        ));
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->send(Operations::modify(
                'cn=user,dc=foo,dc=bar',
                Change::replace(
                    'governingStructureRule',
                    '1',
                ),
            ));
            self::fail('A modify of a NO-USER-MODIFICATION type should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
    }

    public function testThatOperationCompareRequireAuthentication(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->compare(
            'dc=foo,dc=bar',
            'foo',
            'bar',
        );
    }

    public function testThatOperationSearchRequireAuthentication(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->read('dc=foo,dc=bar');
    }

    public function testThatOperationAddRequireAuthentication(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->create(Entry::fromArray(
            'dc=foo,dc=bar',
            ['foo' => 'bar'],
        ));
    }

    public function testThatOperationDeleteRequireAuthentication(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->delete('dc=foo,dc=bar');
    }

    public function testThatOperationModifyRequireAuthentication(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $entry = Entry::fromArray('cn=foo,dc=foo,dc=bar');
        $entry->add('email', 'foo@bar.local');

        $this->ldapClient()->update($entry);
    }

    public function testThatOperationModifyDnRequireAuthentication(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->move(
            'dc=foo,dc=bar',
            'cn=here, dc=foo, dc=bar',
        );
    }

    public function testWhoAmIWhenAuthenticated(): void
    {
        $this->authenticateUser();
        $output = $this->ldapClient()->whoami();

        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $output,
        );
    }

    public function testWhoAmIWhenNotAuthenticated(): void
    {
        $output = $this->ldapClient()->whoami();

        $this->assertSame(
            '',
            $output,
        );
    }

    public function testALostConnectionSecuredWithStartTlsIsNotReopenedInTheClear(): void
    {
        $client = $this->buildClient('tcp');
        $client->startTls();
        $client->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $this->createServerProcess('tcp');

        $failures = [
            $this->connectionFails(static fn(): mixed => $client->whoami()),
            $this->connectionFails(static fn(): mixed => $client->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            )),
        ];
        $client->disconnect();
        $client->startTls();
        $client->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        self::assertSame(
            [
                [
                    true,
                    true,
                ],
                true,
                'dn:cn=user,dc=foo,dc=bar',
            ],
            [
                $failures,
                $client->isEncrypted(),
                $client->whoami(),
            ],
        );
    }

    public function testUnbindingALostConnectionSecuredWithStartTlsAllowsANewOne(): void
    {
        $client = $this->buildClient('tcp');
        $client->startTls();
        $this->createServerProcess('tcp');
        $isLost = $this->connectionFails(static fn(): mixed => $client->whoami());

        // An explicit unbind accepts the loss, as a disconnect does, and ends the refusal to reconnect in the clear.
        $client->unbind();
        $client->startTls();

        self::assertSame(
            [
                true,
                true,
                '',
            ],
            [
                $isLost,
                $client->isEncrypted(),
                $client->whoami(),
            ],
        );
    }

    public function testARequestAfterASearchThatItsHandlerCutShortGetsItsOwnAnswer(): void
    {
        $this->authenticateUser();
        $search = Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useEntryHandler(static fn(): never => throw new RuntimeException('Enough.'));

        try {
            $this->ldapClient()->sendAndReceive($search);
            self::fail('The search should have ended with the exception of its handler.');
        } catch (RuntimeException $e) {
            self::assertSame(
                'Enough.',
                $e->getMessage(),
            );
        }

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testARequestSentWithinASearchHandlerFailsInsteadOfLosingTheOtherResults(): void
    {
        $this->authenticateUser();
        $search = Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useEntryHandler(fn(): mixed => $this->ldapClient()->whoami());

        $this->expectException(ProtocolException::class);

        $this->ldapClient()->sendAndReceive($search);
    }

    public function testASearchThatLostAResultToARequestOfItsHandlerFailsEvenIfTheHandlerCarriesOn(): void
    {
        $this->authenticateUser();
        $search = Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useEntryHandler(function (): void {
                try {
                    $this->ldapClient()->whoami();
                } catch (ProtocolException) {
                }
            });

        $this->expectException(ConnectionException::class);

        $this->ldapClient()->sendAndReceive($search);
    }

    public function testABindThatFailsWithinASearchHandlerDoesNotTakeEffect(): void
    {
        $this->authenticateUser();
        $search = Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useEntryHandler(fn(): mixed => $this->ldapClient()->bind(
                'cn=admin,dc=foo,dc=bar',
                '12345',
            ));

        try {
            $this->ldapClient()->sendAndReceive($search);
            self::fail('The search should have ended with the failure of the bind.');
        } catch (ProtocolException) {
        }

        self::assertSame(
            '',
            $this->ldapClient()->whoami(),
        );
    }

    public function testASearchDoesNotReturnTheResultsOfAnotherOnAConnectionThatItsHandlerOpened(): void
    {
        $this->authenticateUser();
        $hasReconnected = false;
        $search = Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useEntryHandler(function () use (&$hasReconnected): void {
                if ($hasReconnected) {
                    return;
                }
                $hasReconnected = true;
                $this->ldapClient()->disconnect();
                $this->authenticateUser();

                try {
                    $this->ldapClient()->sendAndReceive(
                        Operations::search(Filters::present('objectClass'))
                            ->base('dc=foo,dc=bar')
                            ->useEntryHandler(static fn(): never => throw new RuntimeException('Enough.')),
                    );
                } catch (RuntimeException) {
                }
            });

        $this->expectException(ConnectionException::class);
        $this->expectExceptionMessage('The connection was closed while waiting for a response.');

        $this->ldapClient()->sendAndReceive($search);
    }

    public function testASearchHandlerCanReconnectToSendItsOwnRequests(): void
    {
        $this->ldapClient()->whoami();
        $this->authenticateUser();
        $identity = null;
        $search = Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->useEntryHandler(function () use (&$identity): never {
                $this->ldapClient()->disconnect();
                $this->authenticateAdmin();
                $identity = $this->ldapClient()->whoami();

                throw new RuntimeException('Enough.');
            });

        try {
            $this->ldapClient()->sendAndReceive($search);
        } catch (RuntimeException) {
        }

        self::assertSame(
            'dn:cn=admin,dc=foo,dc=bar',
            $identity,
        );
    }

    public function testAWhoAmIRequestCarryingAValueIsAnsweredWithoutEndingTheSession(): void
    {
        try {
            $this->ldapClient()->sendAndReceive(new ExtendedRequest(
                ExtendedRequest::OID_WHOAMI,
                'foo',
            ));
            $this->fail('A WhoAmI request carrying a value should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::PROTOCOL_ERROR,
                $e->getCode(),
            );
        }

        $this->assertSame(
            '',
            $this->ldapClient()->whoami(),
        );
    }

    public function testAStartTlsRequestCarryingAValueIsRefusedAndTheSessionStaysInTheClear(): void
    {
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            new ExtendedRequest(
                ExtendedRequest::OID_START_TLS,
                'foo',
            ),
        ));
        $refused = $this->resultCodesFor(
            $queue,
            1,
        );
        $queue->sendMessage(new LdapMessageRequest(
            2,
            Operations::whoami(),
        ));
        $answered = $this->resultCodesFor(
            $queue,
            2,
        );
        $queue->close();

        $this->assertSame(
            [
                [1 => ResultCode::PROTOCOL_ERROR],
                [2 => ResultCode::SUCCESS],
            ],
            [
                $refused,
                $answered,
            ],
        );
    }

    public function testItCanHandlingPaging(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', ['--entries=5000', '--max-search-lookthrough=0']);
        $this->authenticateUser();

        $allEntries = [];
        $iterations = 0;

        $search = Operations::search(Filters::raw('(employeeNumber=*)'))->base('dc=foo,dc=bar');
        $paging = $this->ldapClient()->paging($search);

        while ($paging->hasEntries()) {
            $iterations++;
            $entries = $paging->getEntries(100);
            $allEntries = array_merge(
                $allEntries,
                $entries->toArray(),
            );
        }

        $this->assertSame(50, $iterations);
        $this->assertCount(5000, $allEntries);
    }

    public function testAPagedSearchUnderASmallHeldSizeReturnsEveryEntryInPagesThatEndEarly(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                '--entries=200',
                '--max-held-request-size=200000',
                '--max-request-size=40000',
                '--max-request-elements=100',
            ],
        );
        $this->authenticateUser();

        $allEntries = [];
        $iterations = 0;

        $search = Operations::search(Filters::raw('(employeeNumber=*)'))->base('dc=foo,dc=bar');
        $paging = $this->ldapClient()->paging($search);

        while ($paging->hasEntries()) {
            $iterations++;
            $allEntries = array_merge(
                $allEntries,
                $paging->getEntries(100)->toArray(),
            );
        }

        $this->assertCount(
            200,
            $allEntries,
        );
        $this->assertGreaterThan(
            2,
            $iterations,
        );
    }

    /**
     * @return iterable<string, array{list<Control>}>
     */
    public static function collectedResponseControls(): iterable
    {
        yield 'a page' => [[new PagingControl(
            5,
            '',
        )]];
        yield 'a VLV window' => [[
            new VlvControl(
                before: 0,
                after: 0,
                offset: 1,
                count: 0,
            ),
            new SortingControl(SortKey::ascending('cn')),
        ]];
    }

    /**
     * @param list<Control> $controls
     */
    #[DataProvider('collectedResponseControls')]
    public function testAResponseItsOwnRequestLeavesNoRoomForIsAnAdministrativeLimitRatherThanBusy(
        array $controls,
    ): void {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                '--entries=3',
                '--entry-padding=650000',
                '--max-held-request-size=900000',
                '--max-request-size=100000',
                '--max-request-elements=40',
            ],
        );
        $this->authenticateUser();

        try {
            $this->ldapClient()->sendAndReceive(
                Operations::search(Filters::or(
                    Filters::equal(
                        'sn',
                        'Entry',
                    ),
                    Filters::equal(
                        'description',
                        str_repeat(
                            'f',
                            95_000,
                        ),
                    ),
                ))->base('dc=foo,dc=bar'),
                ...$controls,
            );
            self::fail('The response should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }
    }

    public function testPagedSearchHonorsAGenerousSeparatePagedLookthroughLimit(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', [
            '--entries=50',
            '--max-search-lookthrough=10',
            '--max-search-paged-lookthrough=100000',
        ]);
        $this->authenticateUser();

        $search = Operations::search(Filters::raw(self::PHP_EVALUATED_FILTER))->base('dc=foo,dc=bar');
        $paging = $this->ldapClient()->paging($search);

        $count = 0;
        while ($paging->hasEntries()) {
            // The page must exceed the regular limit, since each page gets its own lookthrough budget.
            $count += count($paging->getEntries(20)->toArray());
        }

        $this->assertSame(
            50,
            $count,
        );
    }

    public function testPagedSearchFallsBackToRegularLookthroughWhenPagedUnset(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', [
            '--entries=50',
            '--max-search-lookthrough=10',
            '--max-search-paged-lookthrough=0',
        ]);
        $this->authenticateUser();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $search = Operations::search(Filters::raw(self::PHP_EVALUATED_FILTER))->base('dc=foo,dc=bar');
        $paging = $this->ldapClient()->paging($search);
        while ($paging->hasEntries()) {
            $paging->getEntries(500);
        }
    }

    public function testPerIdentityRuleAppliesAuthenticatedLookthrough(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', [
            '--entries=50',
            '--max-search-lookthrough=5000',
            '--authenticated-lookthrough=5',
        ]);
        $this->authenticateUser();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->ldapClient()->search(
            Operations::search(Filters::raw(self::PHP_EVALUATED_FILTER))->base('dc=foo,dc=bar')->useSubtreeScope(),
        );
    }

    public function testASearchStoppedByItsLookthroughLimitSendsTheEntriesItMatchedBeforeTheError(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                '--entries=50',
                '--max-search-lookthrough=5000',
                '--authenticated-lookthrough=5',
            ],
        );
        $queue = $this->boundRawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            2,
            Operations::search(Filters::raw(self::PHP_EVALUATED_FILTER))->base('dc=foo,dc=bar')->useSubtreeScope(),
        ));
        $entries = 0;

        do {
            $response = $queue->getMessage(2)->getResponse();
            $entries += $response instanceof SearchResultEntry ? 1 : 0;
        } while (!$response instanceof SearchResultDone && $entries <= 50);

        self::assertInstanceOf(
            SearchResultDone::class,
            $response,
        );
        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $response->getResultCode(),
        );
        self::assertGreaterThan(
            0,
            $entries,
        );
    }

    public function testItDoesASearchWhenPagingIsNotMarkedAsCritical(): void
    {
        $this->authenticateUser();

        $search = Operations::search(Filters::raw('(cn=user)'))->base('dc=foo,dc=bar');
        $paging = $this->ldapClient()->paging($search);
        $result = $paging->getEntries();

        $this->assertFalse($paging->hasEntries());
        $this->assertNotEmpty($result->toArray());
    }

    public function testItKeepsAnSSLConnectionAliveWhenALaterConnectionEnds(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--tls=ldaps'],
        );

        $established = $this->ldapClient();
        $established->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $later = $this->buildClient(
            'tcp',
            true,
        );
        $later->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $later->unbind();

        // Give the connection handler the moment it needs to end before the established one is used again.
        usleep(250_000);

        $this->assertNotNull($established->read(''));
    }

    public function testItCanRunOverUnixSocket(): void
    {
        $this->stopServer();
        $this->createServerProcess('unix');

        $result = $this->ldapClient()->read('');
        $this->assertNotNull($result);
    }

    public function testAUnixSocketSatisfiesTheConfidentialityRequirement(): void
    {
        $this->stopServer();
        $this->createServerProcess('unix', ['--require-confidentiality=bind']);

        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testRequiringAllOperationsRefusesASearchInTheClear(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', ['--require-confidentiality=all']);

        try {
            $this->ldapClient()->read('');
            $this->fail('Expected the search to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::CONFIDENTIALITY_REQUIRED,
                $e->getCode(),
            );
        }
    }

    public function testAMalformedDnIsAnsweredRatherThanEndingTheSession(): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->send(Operations::rename(
                'garbage-no-equals',
                'cn=x',
                true,
            ));
            $this->fail('Expected the rename to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::INVALID_DN_SYNTAX,
                $e->getCode(),
            );
        }

        // The session must survive: a malformed DN is one operation failing, not a protocol error.
        $this->assertNotNull($this->ldapClient()->read(''));
    }

    #[DataProvider('malformedTargetDnProvider')]
    public function testARequestNamingAMalformedDnIsAnsweredWithInvalidDnSyntax(RequestInterface $request): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->send($request);
            $this->fail('A request naming a malformed DN should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::INVALID_DN_SYNTAX,
                $e->getCode(),
            );
        }
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function malformedTargetDnProvider(): iterable
    {
        yield 'a modify target' => [
            Operations::modify(
                'nonsense,dc=foo,dc=bar',
                Change::replace(
                    'description',
                    'x',
                ),
            ),
        ];
        yield 'a delete target' => [Operations::delete('cn=a,,dc=foo,dc=bar')];
        yield 'a compare target' => [
            Operations::compare(
                '=x,dc=foo,dc=bar',
                'cn',
                'x',
            ),
        ];
        yield 'a delete target with a null byte before a type' => [Operations::delete("cn=missing,\0dc=foo,dc=bar")];
        yield 'a compare target with a tab before a type' => [
            Operations::compare(
                "cn=missing,\tdc=foo,dc=bar",
                'cn',
                'missing',
            ),
        ];
        yield 'an add named with a null byte before the equals sign' => [
            Operations::add(Entry::fromArray(
                "cn\0=missing,dc=foo,dc=bar",
                ['cn' => 'missing', 'sn' => 'missing', 'objectClass' => 'person'],
            )),
        ];
        yield 'a delete target with a line feed before the equals sign' => [
            Operations::delete("cn\n=missing,dc=foo,dc=bar"),
        ];
        yield 'a search base with a line feed before a type' => [
            Operations::search(Filters::present('objectClass'))
                ->base("cn=user,\ndc=foo,dc=bar")
                ->useBaseScope(),
        ];
        // The rename target is missing, so only the new superior can account for the refusal.
        yield 'a new superior' => [
            Operations::move(
                'cn=missing,dc=foo,dc=bar',
                'nonsense,dc=foo,dc=bar',
            ),
        ];
    }

    #[DataProvider('nonUtf8DnProvider')]
    public function testARequestNamingADnThatIsNotUtf8IsAnsweredWithInvalidDnSyntaxForAnyIdentity(
        RequestInterface $request,
    ): void {
        $this->authenticateUser();

        try {
            $this->ldapClient()->send($request);
            $this->fail('A request naming a DN that is not UTF-8 should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::INVALID_DN_SYNTAX,
                $e->getCode(),
            );
        }

        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function nonUtf8DnProvider(): iterable
    {
        $values = [
            'raw octets' => "\xFF\xFE",
            'a hexpair' => '\FF',
            'a hexpair before a raw octet' => '\C3' . "\xA9",
            'a raw octet before a hexpair' => "\xC3" . '\A9',
        ];

        foreach ($values as $kind => $value) {
            yield "a search base, $kind" => [
                Operations::search(Filters::present('objectClass'))->base("cn=$value,dc=foo,dc=bar"),
            ];
            yield "a compare target, $kind" => [
                Operations::compare(
                    "cn=$value,dc=foo,dc=bar",
                    'cn',
                    'x',
                ),
            ];
            yield "a delete target, $kind" => [Operations::delete("cn=$value,dc=foo,dc=bar")];
            yield "a modify target, $kind" => [
                Operations::modify(
                    "cn=$value,dc=foo,dc=bar",
                    Change::replace(
                        'description',
                        'x',
                    ),
                ),
            ];
            yield "an add target, $kind" => [
                Operations::add(Entry::fromArray(
                    "cn=$value,dc=foo,dc=bar",
                    ['objectClass' => 'person', 'cn' => 'x', 'sn' => 'x'],
                )),
            ];
            yield "a rename target, $kind" => [
                Operations::rename(
                    "cn=$value,dc=foo,dc=bar",
                    'cn=b',
                ),
            ];
            yield "a new superior, $kind" => [
                Operations::move(
                    'cn=user,dc=foo,dc=bar',
                    "ou=$value,dc=foo,dc=bar",
                ),
            ];
            yield "a new rdn, $kind" => [
                Operations::rename(
                    'cn=user,dc=foo,dc=bar',
                    "cn=$value",
                ),
            ];
        }
    }

    public function testASearchCarryingATrailingComponentItDoesNotRecognizeIsAnswered(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new TrailingComponentRequest(Operations::read('')),
            ));
            $entry = $queue->getMessage(1)->getResponse();
            $done = $queue->getMessage(1)->getResponse();

            $this->assertInstanceOf(
                SearchResultEntry::class,
                $entry,
            );
            $this->assertInstanceOf(
                SearchResultDone::class,
                $done,
            );
            $this->assertSame(
                ResultCode::SUCCESS,
                $done->getResultCode(),
            );
        } finally {
            $queue->close();
        }
    }

    public function testACompareCarryingATrailingComponentItDoesNotRecognizeIsAnswered(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                Operations::bind(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                ),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                new TrailingComponentRequest(Operations::compare(
                    'cn=user,dc=foo,dc=bar',
                    'cn',
                    'user',
                )),
            ));
            $response = $queue->getMessage(2)->getResponse();

            $this->assertInstanceOf(
                CompareResponse::class,
                $response,
            );
            $this->assertSame(
                ResultCode::COMPARE_TRUE,
                $response->getResultCode(),
            );
        } finally {
            $queue->close();
        }
    }

    public function testAnUnescapedCommaInANewRdnIsRefused(): void
    {
        $this->authenticateAdmin();
        $this->ldapClient()->create($this->personEntry('comma-src'));

        try {
            $this->ldapClient()->send(Operations::rename(
                'cn=comma-src,dc=foo,dc=bar',
                new Rdn('cn', 'Smith, John'),
                true,
            ));
            $this->fail('Expected the rename to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::INVALID_DN_SYNTAX,
                $e->getCode(),
            );
        }
        $this->authenticateUser();

        $this->assertNotNull($this->ldapClient()->read('cn=comma-src,dc=foo,dc=bar'));
    }

    public function testAnAddWithAMalformedDnIsAnsweredRatherThanEndingTheSession(): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->send(Operations::add(Entry::fromArray('garbage-no-equals', [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['x'],
                'sn' => ['y'],
            ])));
            $this->fail('Expected the add to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::INVALID_DN_SYNTAX,
                $e->getCode(),
            );
        }

        $this->assertNotNull($this->ldapClient()->read(''));
    }

    public function testASearchWithAMalformedBaseDnReportsInvalidDnSyntax(): void
    {
        $this->authenticateUser();

        try {
            $this->ldapClient()->search(
                Operations::search(Filters::present('objectClass'))
                    ->base('garbage-no-equals')
                    ->useSubtreeScope(),
            );
            $this->fail('Expected the search to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::INVALID_DN_SYNTAX,
                $e->getCode(),
            );
        }
    }

    public function testAMalformedRequestCarryingMessageIdZeroEndsTheSession(): void
    {
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            0,
            Operations::read(''),
            new Control(
                Control::OID_PAGING,
                false,
                'not-a-paging-control',
            ),
        ));

        try {
            $queue->getMessage();
            $this->fail('The malformed request was answered.');
        } catch (UnsolicitedNotificationException $e) {
            $this->assertTrue($e->isNoticeOfDisconnection());
        } finally {
            $queue->close();
        }
    }

    public function testAControlWhoseCriticalityRepeatsIsAnsweredWithoutEndingTheSession(): void
    {
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            Operations::read(''),
            new EncodedFieldsControl(
                Control::OID_MANAGE_DSA_IT,
                Asn1::boolean(true),
                Asn1::boolean(false),
            ),
        ));
        $refused = $this->resultCodesFor(
            $queue,
            1,
        );
        $queue->sendMessage(new LdapMessageRequest(
            2,
            Operations::whoami(),
        ));
        $answered = $this->resultCodesFor(
            $queue,
            2,
        );
        $queue->close();

        $this->assertSame(
            [
                [1 => ResultCode::PROTOCOL_ERROR],
                [2 => ResultCode::SUCCESS],
            ],
            [
                $refused,
                $answered,
            ],
        );
    }

    public function testAResponseSentToTheServerEndsTheSessionAsAProtocolError(): void
    {
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            new ResponseSentAsRequest(new SearchResultDone(ResultCode::SUCCESS)),
        ));

        try {
            $queue->getMessage();
            $this->fail('The response sent to the server was answered.');
        } catch (UnsolicitedNotificationException $e) {
            $this->assertTrue($e->isNoticeOfDisconnection());
            $this->assertSame(
                [ResultCode::PROTOCOL_ERROR, 'The message could not be processed.'],
                [$e->getCode(), $e->getMessage()],
            );
        } finally {
            $queue->close();
        }
    }

    public function testItCanHandleMultipleClients(): void
    {
        $this->ldapClient()->read();
        $client2 = $this->getClient($this->ldapClient()->getOptions());

        $result = $client2->read();
        $this->assertNotNull($result);
    }

    public function testAnonymousBindSucceeds(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', ['--allow-anonymous']);

        $response = $this->ldapClient()
            ->send(Operations::bindAnonymously())
            ?->getResponse();

        $this->assertInstanceOf(
            BindResponse::class,
            $response,
        );
        $this->assertSame(
            0,
            $response->getResultCode(),
        );
    }

    public function testAWriteAfterAnUnauthenticatedBindIsNotStampedWithTheNameItGave(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                '--allow-anonymous',
                '--allow-anonymous-writes',
            ],
        );

        $this->ldapClient()->send(Operations::bindAnonymously('cn=user,dc=foo,dc=bar'));
        $this->ldapClient()->send(Operations::modify(
            'cn=user,dc=foo,dc=bar',
            Change::add(
                'description',
                'unauthenticated',
            ),
        ));
        $this->authenticateUser();

        $this->assertSame(
            [''],
            $this->ldapClient()
                ->readOrFail(
                    'cn=user,dc=foo,dc=bar',
                    ['modifiersName'],
                )
                ->get('modifiersName')
                ?->getValues(),
        );
    }

    public function testAnAnonymousBindIsRefusedAsInappropriateAuthenticationWhenAnonymousAccessIsOff(): void
    {
        try {
            $this->ldapClient()->send(Operations::bindAnonymously());
            $this->fail('An anonymous bind should not have been accepted.');
        } catch (BindException $e) {
            $this->assertSame(
                ResultCode::INAPPROPRIATE_AUTHENTICATION,
                $e->getCode(),
            );
        }
    }

    /**
     * RFC 4513 5.1.2 names unwillingToPerform for a bind supplying a name but no password.
     */
    public function testABindWithANameAndNoPasswordIsRefusedAsUnwillingToPerform(): void
    {
        // Built directly, since the client refuses to send a simple bind carrying an empty password.
        try {
            $this->ldapClient()->send(Operations::bindAnonymously('cn=admin,dc=foo,dc=bar'));
            $this->fail('A name with an empty password should not have been accepted.');
        } catch (BindException $e) {
            $this->assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }
    }

    #[DataProvider('generatedEntryWriteProvider')]
    public function testAWriteOnAGeneratedEntryIsRefusedRatherThanReportedMissing(RequestInterface $request): void
    {
        $this->authenticateAdmin();

        // Proves the entry the refusal talks about is the one the same connection can read.
        $this->assertNotNull($this->ldapClient()->read(''));

        try {
            $this->ldapClient()->sendAndReceive($request);
            $this->fail('A write on a generated entry should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function generatedEntryWriteProvider(): iterable
    {
        foreach (GeneratedEntry::cases() as $entry) {
            yield "add the {$entry->name} entry" => [
                Operations::add(Entry::fromArray($entry->value, ['objectClass' => 'device', 'cn' => 'shadow'])),
            ];
            yield "modify the {$entry->name} entry" => [
                Operations::modify($entry->value, Change::add('description', 'probe')),
            ];
            yield "delete the {$entry->name} entry" => [
                Operations::delete($entry->value),
            ];
            yield "rename the {$entry->name} entry" => [
                Operations::rename($entry->value, 'cn=shadow'),
            ];
        }

        // RFC 4511 4.9 lets a rename name the root DSE as the new superior, which is where the reserved names sit.
        yield 'rename another entry onto a generated name' => [
            new ModifyDnRequest(
                'dc=foo,dc=bar',
                'cn=monitor',
                true,
                '',
            ),
        ];
    }

    #[DataProvider('generatedParentProvider')]
    public function testPlacingAnEntryBeneathAGeneratedEntryIsRefused(RequestInterface $request): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->sendAndReceive($request);
            $this->fail('An entry beneath a generated entry should have been refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function generatedParentProvider(): iterable
    {
        foreach (GeneratedEntry::cases() as $entry) {
            // Beneath the RootDSE lies only a naming context's root: the placement rules settle it.
            if ($entry === GeneratedEntry::RootDse) {
                continue;
            }

            yield "move beneath the {$entry->name} entry" => [
                new ModifyDnRequest(
                    'cn=user,dc=foo,dc=bar',
                    'cn=user',
                    true,
                    $entry->value,
                ),
            ];
            yield "add beneath the {$entry->name} entry" => [
                Operations::add(Entry::fromArray(
                    "cn=child,{$entry->value}",
                    ['objectClass' => 'device', 'cn' => 'child'],
                )),
            ];
        }
    }

    public function testAGeneratedEntryLeavesNoShadowInASubtreeSearch(): void
    {
        $this->authenticateAdmin();

        try {
            $this->ldapClient()->create(Entry::fromArray(
                'cn=Subschema',
                ['objectClass' => 'device', 'cn' => 'Subschema', 'description' => 'SHADOW'],
            ));
            $this->fail('A shadow entry should not have been created.');
        } catch (OperationException) {
        }
        $this->authenticateUser();

        $this->assertCount(
            0,
            $this->ldapClient()->search(
                Operations::search(Filters::equal('description', 'SHADOW'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
            ),
        );
    }

    /**
     * RFC 4511 4.2 requires protocolError for an unsupported version, whatever the bind method is.
     */
    public function testAnUnsupportedVersionIsRefusedAsProtocolErrorWhenTheBindMethodIsAlsoUnavailable(): void
    {
        // Anonymous binds are disabled on this server, which is the refusal the version must outrank.
        try {
            $this->ldapClient()->send(Operations::bindAnonymously()->setVersion(2));
            $this->fail('An unsupported version should not have been accepted.');
        } catch (BindException $e) {
            $this->assertSame(
                ResultCode::PROTOCOL_ERROR,
                $e->getCode(),
            );
        }
    }

    public function testAnUnsupportedVersionIsRefusedAsProtocolErrorOnASimpleBind(): void
    {
        try {
            $this->ldapClient()->send(Operations::bind(
                'cn=admin,dc=foo,dc=bar',
                '12345',
            )->setVersion(2));
            $this->fail('An unsupported version should not have been accepted.');
        } catch (BindException $e) {
            $this->assertSame(
                ResultCode::PROTOCOL_ERROR,
                $e->getCode(),
            );
        }
    }

    public function testRenameWithoutDeleteKeepsOldRdn(): void
    {
        $this->asAdmin(function (LdapClient $admin): void {
            $admin->create(Entry::fromArray(
                'cn=torenameold,dc=foo,dc=bar',
                [
                    'cn' => 'torenameold',
                    'sn' => 'RenameOld',
                    'objectClass' => 'inetOrgPerson',
                ],
            ));
            $admin->rename(
                'cn=torenameold,dc=foo,dc=bar',
                'cn=torenamednew',
                false,
            );
        });

        $result = $this->ldapClient()->read('cn=torenamednew,dc=foo,dc=bar', ['cn']);
        $this->assertNotNull($result);
        $cn = $result->get('cn');
        $this->assertNotNull($cn);
        $this->assertContains(
            'torenameold',
            $cn->getValues(),
        );
        $this->assertContains(
            'torenamednew',
            $cn->getValues(),
        );
    }

    public function testSetOptionsForceDisconnectsClient(): void
    {
        $this->authenticateUser();
        $this->ldapClient()->setOptions(
            options: new ClientOptions(),
            forceDisconnect: true,
        );

        $this->assertFalse($this->ldapClient()->isConnected());
    }

    public function testItCanEndPagingEarly(): void
    {
        $this->authenticateUser();

        $search = Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar');
        $paging = $this->ldapClient()->paging($search);

        $paging->getEntries(1);
        $this->assertTrue($paging->hasEntries());

        $paging->end();
        $this->assertFalse($paging->hasEntries());
    }

    public function testANegativePageSizeIsRejectedOnASubsequentPagingRequest(): void
    {
        $this->authenticateUser();

        $search = Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar');

        $response = $this->ldapClient()->sendAndReceive(
            $search,
            new PagingControl(1, ''),
        );
        $paging = $response->controls()->get(Control::OID_PAGING);

        $this->assertInstanceOf(
            PagingControl::class,
            $paging,
        );
        $this->assertNotSame(
            '',
            $paging->getCookie(),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::PROTOCOL_ERROR);

        $this->ldapClient()->sendAndReceive(
            $search,
            new PagingControl(-1, $paging->getCookie()),
        );
    }

    public function testANegativePageSizeIsRejectedOnTheInitialPagingRequest(): void
    {
        $this->authenticateUser();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::PROTOCOL_ERROR);

        $this->ldapClient()->sendAndReceive(
            Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar'),
            new PagingControl(-1, ''),
        );
    }

    public function testAPagingContinuationWithAnotherFilterIsAnOperationsError(): void
    {
        $this->authenticateUser();

        $cookie = $this->firstPageCookie(Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar'));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OPERATIONS_ERROR);

        $this->ldapClient()->sendAndReceive(
            Operations::search(Filters::present('cn'))->base('dc=foo,dc=bar'),
            new PagingControl(
                1,
                $cookie,
            ),
        );
    }

    public function testAPagingContinuationAskingForAttributeOptionsIsAnOperationsError(): void
    {
        $this->authenticateUser();

        $cookie = $this->firstPageCookie(Operations::search(Filters::present('objectClass'))
            ->base('dc=foo,dc=bar')
            ->select('cn'));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::OPERATIONS_ERROR);

        $this->ldapClient()->sendAndReceive(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->select('cn;lang-en'),
            new PagingControl(
                1,
                $cookie,
            ),
        );
    }

    public function testAPagedSearchWithAnUndefinedFilterItemReturnsEachPage(): void
    {
        $this->authenticateUser();

        // RFC 4511 §4.5.1.7: an item naming an attribute that is not a valid description is Undefined, not an error.
        $paging = $this->ldapClient()->paging(
            Operations::search(Filters::or(
                Filters::present('objectClass'),
                Filters::equal(
                    'bad_attr',
                    'x',
                ),
            ))->base('dc=foo,dc=bar'),
            1,
        );

        $this->assertCount(
            1,
            $paging->getEntries(),
        );
        $this->assertCount(
            1,
            $paging->getEntries(),
        );
    }

    public function testAnUnfinishedPagingSessionIsDiscardedOnceTheCapIsReached(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--max-paging-sessions=2'],
        );
        $this->authenticateUser();

        $search = Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar');

        // Each takes a page and stops, so none of them releases its slot.
        $first = $this->ldapClient()->paging($search, 1);
        $first->getEntries();
        $this->ldapClient()->paging($search, 1)->getEntries();
        $this->ldapClient()->paging($search, 1)->getEntries();

        $this->expectException(OperationException::class);

        $first->getEntries();
    }

    public function testSighupWithNoReloaderConfiguredRereadsTheDirectorySettingsAndIsCounted(): void
    {
        $this->requirePosix();
        $this->createServerProcess(
            'tcp',
            ['--monitor', '--log'],
        );
        $this->authenticateAdmin();

        $this->sendServerSignal(SIGHUP);

        // Waiting for the server to say it handled the signal beats sleeping and hoping that it did.
        $this->waitForServerOutput('Server configuration reloaded');

        $this->assertSame(
            ['1'],
            $this->waitForMonitorValues(
                'configReloadCount',
                ['1'],
            ),
        );
        $this->assertNotNull($this->monitorEntry()->get('configReloadTime'));
    }

    public function testAReloadThatIsActuallyPerformedIsCounted(): void
    {
        $this->requirePosix();
        $flagFile = sys_get_temp_dir() . '/freedsx_reload_' . uniqid('', true);
        touch($flagFile);
        $this->createServerProcess(
            'tcp',
            ['--monitor', '--log', '--reload-flag-file=' . $flagFile],
        );
        $this->authenticateAdmin();

        try {
            $this->sendServerSignal(SIGHUP);
            $this->waitForServerOutput('Server configuration reloaded');

            $this->assertSame(
                ['1'],
                $this->waitForMonitorValues(
                    'configReloadCount',
                    ['1'],
                ),
            );
            $this->assertNotNull($this->monitorEntry()->get('configReloadTime'));
        } finally {
            @unlink($flagFile);
        }
    }

    public function testTheOperationsAClosedConnectionPerformedAreCountedInTheMonitor(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--monitor', '--log'],
        );
        $session = $this->buildClient('tcp');
        $session->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $session->read('cn=user,dc=foo,dc=bar');

        $session->unbind();
        $this->waitForServerOutput('The client connection has closed.');
        $this->authenticateAdmin();

        $this->assertContains(
            'search=1',
            $this->monitorValues('operationsByType'),
        );
    }

    public function testSighupDoesNotShutdownTheServer(): void
    {
        $this->requirePosix();

        $this->authenticateUser();
        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );

        $this->sendServerSignal(SIGHUP);

        // Give the async signal handler a moment to run before checking state.
        usleep(250_000);

        $this->assertTrue(
            $this->isServerRunning(),
            'The server must remain running after SIGHUP.',
        );

        $newClient = $this->buildClient('tcp');

        try {
            $newClient->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            );
            $this->assertSame(
                'dn:cn=user,dc=foo,dc=bar',
                $newClient->whoami(),
            );
        } finally {
            try {
                $newClient->unbind();
            } catch (Throwable) {
                // Connection may already be closed; ignore unbind failures.
            }
        }
    }

    /**
     * @param Closure(): mixed $operation
     */
    private function connectionFails(Closure $operation): bool
    {
        try {
            $operation();
        } catch (ConnectionException) {
            return true;
        }

        return false;
    }

    /**
     * Takes the first page of a paged search and returns the cookie that resumes it.
     */
    private function firstPageCookie(SearchRequest $search): string
    {
        $paging = $this->ldapClient()
            ->sendAndReceive(
                $search,
                new PagingControl(
                    1,
                    '',
                ),
            )
            ->controls()
            ->get(Control::OID_PAGING);

        $this->assertInstanceOf(
            PagingControl::class,
            $paging,
        );
        $this->assertNotSame(
            '',
            $paging->getCookie(),
        );

        return $paging->getCookie();
    }

    private function monitorEntry(): Entry
    {
        foreach ($this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'))
                ->base('cn=monitor')
                ->useBaseScope(),
        ) as $entry) {
            return $entry;
        }

        self::fail('The cn=monitor entry was not served.');
    }

    /**
     * @return list<string>
     */
    private function monitorValues(string $attribute): array
    {
        return array_values(
            $this->monitorEntry()
                ->get($attribute)
                ?->getValues() ?? [],
        );
    }

    /**
     * Re-reads cn=monitor until the attribute holds the values, as the server publishes them after it logs the change.
     *
     * @param list<string> $expected
     * @return list<string> the values last read
     */
    private function waitForMonitorValues(
        string $attribute,
        array $expected,
    ): array {
        $deadline = microtime(true) + 5.0;
        $values = $this->monitorValues($attribute);

        while ($values !== $expected && microtime(true) < $deadline) {
            usleep(100_000);
            $values = $this->monitorValues($attribute);
        }

        return $values;
    }

    private static function addedRoot(): Entry
    {
        return Entry::fromArray(
            'o=added',
            [
                'o' => 'added',
                'objectClass' => 'organization',
            ],
        );
    }

    private function personEntry(string $cn): Entry
    {
        return Entry::fromArray("cn={$cn},dc=foo,dc=bar", [
            'objectClass' => ['inetOrgPerson'],
            'cn' => [$cn],
            'sn' => ['Test'],
        ]);
    }

    /**
     * @param list<string> $selectors
     * @return list<string>
     */
    private function attributeNamesOf(
        string $dn,
        array $selectors,
    ): array {
        return array_keys($this->ldapClient()
            ->readOrFail($dn, $selectors)
            ->toArray());
    }
}
