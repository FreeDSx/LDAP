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
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Control\PwdPolicyResponseControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\PasswordPolicyServerTrait;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\TestWorker;

final class LdapPasswordPolicyServerTest extends ServerTestCase
{
    use PasswordPolicyServerTrait;
    use RawClientQueueTrait;

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const PASSWORD = '12345';

    private const WRONG_PASSWORD = 'nope';

    private const NEW_PASSWORD = 'a-new-password';

    private const UNUSABLE_POLICY_DN = 'cn=unusable-policy-user,dc=foo,dc=bar';

    private const HISTORY_DN = 'cn=history-user,dc=foo,dc=bar';

    private const HISTORY_POLICY_DN = 'cn=history-policy,dc=foo,dc=bar';

    private const LENIENT_POLICY_DN = 'cn=lenient,dc=foo,dc=bar';

    private const MIGRATED_DN = 'cn=migrated-user,dc=foo,dc=bar';

    private const RESET_DN = 'cn=reset-user,dc=foo,dc=bar';

    private const RESET_HISTORY_DN = 'cn=reset-history-user,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const WRITER_DN = 'cn=writer,dc=foo,dc=bar';

    private const HELPDESK_DN = 'cn=helpdesk,dc=foo,dc=bar';

    private const CREATED_LONG_AGO_DN = 'cn=created-long-ago-user,dc=foo,dc=bar';

    private const CREATED_BY_SEED_DN = 'cn=created-by-seed-user,dc=foo,dc=bar';

    private const LOCKING_FAILURES = 2;

    private const USERS_OUTSIDE_THE_WINDOW = [
        'cn=not-yet-valid-user,dc=foo,dc=bar',
        'cn=no-longer-valid-user,dc=foo,dc=bar',
    ];

    public function setUp(): void
    {
        $this->setServerMode('ldap-password-policy');

        parent::setUp();

        $this->createServerProcess('tcp');
    }

    public function testBindUnderResetCarriesThePasswordPolicyControl(): void
    {
        $response = $this->ldapClient()->bind(
            'cn=reset-user,dc=foo,dc=bar',
            '12345',
            Controls::pwdPolicy(),
        );

        $control = $response->controls()->getByClass(PwdPolicyResponseControl::class);

        $this->assertInstanceOf(
            PwdPolicyResponseControl::class,
            $control,
            'A bind under pwdReset should carry the typed password policy response control.',
        );
        $this->assertSame(
            PwdPolicyError::CHANGE_AFTER_RESET,
            $control->getError(),
        );
    }

    /**
     * draft-behera-11 §8.3 pairs changeAfterReset with insufficientAccessRights, not unwillingToPerform.
     */
    public function testAnOperationUnderResetIsRefusedWithInsufficientAccessRights(): void
    {
        $client = $this->ldapClient();
        $client->bind('cn=reset-user,dc=foo,dc=bar', self::PASSWORD);

        try {
            $client->search(
                Operations::search(Filters::equal('cn', 'reset-user'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
                Controls::pwdPolicy(),
            );
            $this->fail('Expected the reset gate to refuse the search.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }
    }

    public function testAPasswordModifyUnderResetNamingAnotherEntryIsRefusedWhetherItExistsOrNot(): void
    {
        $client = $this->ldapClient();
        $client->bind('cn=reset-user,dc=foo,dc=bar', self::PASSWORD);

        foreach ([self::ADMIN_DN, 'cn=nobody,dc=foo,dc=bar'] as $target) {
            try {
                $client->send(Operations::passwordModify(
                    $target,
                    self::WRONG_PASSWORD,
                    'a-fresh-password',
                ));
                $this->fail('Expected the reset gate to refuse a password modify naming another entry.');
            } catch (OperationException $e) {
                $this->assertSame(
                    ResultCode::UNWILLING_TO_PERFORM,
                    $e->getCode(),
                );
            }
        }
    }

    /**
     * draft-behera-11 §8.1.2.2 names StartTLS among the operations a pwdReset identity may still perform.
     */
    public function testStartTlsIsPermittedUnderResetSoTheIdentityCanComply(): void
    {
        $dn = 'cn=reset-user,dc=foo,dc=bar';
        $client = $this->ldapClient();
        $client->bind($dn, self::PASSWORD);

        $client->startTls();
        $client->send(Operations::passwordModify(
            $dn,
            self::PASSWORD,
            'a-fresh-password',
        ));

        // Binding with the new password proves StartTLS was permitted and the change it protects went through.
        $client->bind($dn, 'a-fresh-password');

        $this->assertSame(
            'dn:' . $dn,
            $client->whoami(),
        );
    }

    public function testAddingAnEntryWithAPasswordStampsItsPolicyState(): void
    {
        $dn = 'cn=added-user,dc=foo,dc=bar';
        $client = $this->ldapClient();
        $client->bind(self::ADMIN_DN, self::PASSWORD);

        $client->create(Entry::fromArray(
            $dn,
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['added-user'],
                'sn' => ['Added'],
                'userPassword' => [self::PASSWORD],
            ],
        ));

        $entry = $client->readOrFail(
            $dn,
            [PasswordPolicyOid::NAME_PWD_CHANGED_TIME],
        );

        $this->assertNotNull($entry->get(PasswordPolicyOid::NAME_PWD_CHANGED_TIME));
    }

    public function testAFractionalFailureTimestampIsMatchableByItsOwnValue(): void
    {
        $dn = 'cn=user,dc=foo,dc=bar';
        $this->failBinds($dn, 1);

        $client = $this->ldapClient();
        $client->bind(self::ADMIN_DN, self::PASSWORD);

        $recorded = $client->readOrFail(
            $dn,
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME)?->firstValue();

        $this->assertIsString($recorded);
        $this->assertStringContainsString(
            '.',
            $recorded,
            'The server records these with a fraction to keep repeated failures distinct.',
        );

        $found = $client->search(
            Operations::search(
                Filters::equal(PasswordPolicyOid::NAME_PWD_FAILURE_TIME, $recorded),
            )
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
        );

        $this->assertCount(
            1,
            $found,
            'A timestamp carrying a fraction must match the value the server itself wrote.',
        );
    }

    public function testBindWithoutPolicyStateCarriesNoControl(): void
    {
        $response = $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $this->assertFalse(
            $response->controls()->has(Control::OID_PWD_POLICY),
            'A clean bind should not carry a password policy response control.',
        );
    }

    public function testAnOutcomeFromAnEarlierRequestDoesNotRideALaterOne(): void
    {
        $queue = $this->rawQueue();

        // Stashes a changeAfterReset outcome, but asks for no control, so nothing consumes it.
        $queue->sendMessage(new LdapMessageRequest(
            1,
            Operations::bind('cn=reset-user,dc=foo,dc=bar', self::PASSWORD),
        ));
        $queue->getMessage(1);

        // A different identity, failing for an unrelated reason, while asking for policy information.
        $queue->sendMessage(new LdapMessageRequest(
            2,
            Operations::bind('cn=user,dc=foo,dc=bar', self::WRONG_PASSWORD),
            Controls::pwdPolicy(),
        ));
        $response = $queue->getMessage(2);
        $queue->close();

        $this->assertFalse(
            $response->controls()->has(Control::OID_PWD_POLICY),
            'The failed bind carried policy state belonging to the identity bound before it.',
        );
    }

    public function testACriticalPasswordPolicyControlIsAcceptedOnANonBindOperation(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            self::PASSWORD,
        );

        // The control may accompany any request, so a critical one must not be refused outside the bind.
        $response = $this->ldapClient()->sendAndReceive(
            Operations::whoami(),
            Controls::pwdPolicy(),
        )->getResponse();

        $this->assertInstanceOf(
            ExtendedResponse::class,
            $response,
        );
        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $response->getValue(),
        );
    }

    public function testACriticalPasswordPolicyControlIsAcceptedOnASearch(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            self::PASSWORD,
        );

        $entries = $this->ldapClient()->search(
            Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar'),
            Controls::pwdPolicy(),
        );

        $this->assertGreaterThan(
            0,
            $entries->count(),
        );
    }

    public function testAUserGovernedByAPolicySubentryIsLockedOut(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=inside-user,ou=secure,dc=foo,dc=bar';
        $this->failBinds($dn, self::MAX_FAILURE);

        $this->expectException(BindException::class);

        $this->ldapClient()->bind($dn, self::PASSWORD);
    }

    public function testAUserGovernedByAPolicySubentryWhoseClassesAreSpelledByOidIsLockedOut(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=inside-oid-user,ou=secure-oid,dc=foo,dc=bar';
        $this->failBinds($dn, self::MAX_FAILURE);

        $this->expectException(BindException::class);

        $this->ldapClient()->bind($dn, self::PASSWORD);
    }

    public function testAUserOutsideAnyAdministrativePointIsNotGoverned(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=outside-user,dc=foo,dc=bar';
        $this->failBinds($dn, self::MAX_FAILURE + 1);

        $this->ldapClient()->bind($dn, self::PASSWORD);

        $this->assertSame(
            'dn:' . $dn,
            $this->ldapClient()->whoami(),
        );
    }

    /**
     * The specification chops ou=exempt, so the policy does not reach entries beneath it.
     */
    public function testABranchChoppedFromTheSpecificationIsNotGoverned(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=exempt-user,ou=exempt,ou=secure,dc=foo,dc=bar';
        $this->failBinds($dn, self::MAX_FAILURE + 1);

        $this->ldapClient()->bind($dn, self::PASSWORD);

        $this->assertSame(
            'dn:' . $dn,
            $this->ldapClient()->whoami(),
        );
    }

    public function testAPolicyAnAdministratorAssignsOutranksTheGoverningSubentry(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=inside-user,ou=secure,dc=foo,dc=bar';
        $this->asAdministrator()->sendAndReceive(Operations::modify(
            $dn,
            Change::replace(
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                self::LENIENT_POLICY_DN,
            ),
        ));
        $this->failBinds(
            $dn,
            self::MAX_FAILURE + 1,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                $dn,
                self::PASSWORD,
            )[0],
        );
    }

    public function testDeletingAnAssignedPolicyLeavesTheUserToTheGoverningSubentry(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=pointer-user,ou=secure,dc=foo,dc=bar';
        $administrator = $this->asAdministrator();
        $administrator->sendAndReceive(Operations::delete(self::LENIENT_POLICY_DN));
        $user = $administrator->readOrFail(
            $dn,
            [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY],
        );
        $this->failBinds(
            $dn,
            self::MAX_FAILURE,
        );

        self::assertFalse($user->has(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY));
        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                $dn,
                self::PASSWORD,
            )[0],
        );
    }

    public function testTheAdministratorReadsWhichPolicyGovernsEachUser(): void
    {
        $this->useSubentryPolicyServer();
        $administrator = $this->asAdministrator();
        $governing = [];

        foreach (['inside-user', 'pointer-user', 'exempt-user', 'outside-user'] as $user) {
            $governing[$user] = $administrator
                ->search(
                    Operations::search(
                        Filters::equal(
                            'cn',
                            $user,
                        ),
                        PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
                    )
                        ->base('dc=foo,dc=bar')
                        ->useSubtreeScope(),
                )
                ->first()
                ?->toArray();
        }

        self::assertSame(
            [
                'inside-user' => [
                    PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => ['cn=policy,ou=secure,dc=foo,dc=bar'],
                ],
                'pointer-user' => [
                    PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => [self::LENIENT_POLICY_DN],
                ],
                'exempt-user' => [],
                'outside-user' => [],
            ],
            $governing,
        );
    }

    public function testTheAdministratorReadsThePolicyBelowAnAdministrativePointThatGovernsThePointItself(): void
    {
        $this->useSubentryPolicyServer();

        self::assertSame(
            [PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY => ['cn=policy,ou=secure,dc=foo,dc=bar']],
            $this->asAdministrator()
                ->readOrFail(
                    'ou=secure,dc=foo,dc=bar',
                    [PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY],
                )
                ->toArray(),
        );
    }

    public function testAPolicyThatCannotBeReadIsStillReportedAsTheOneInEffect(): void
    {
        self::assertSame(
            ['dc=foo,dc=bar'],
            $this->asAdministrator()
                ->readOrFail(
                    self::UNUSABLE_POLICY_DN,
                    [PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY],
                )
                ->get(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY)
                ?->getValues(),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function identityWithoutPolicyAssignmentProvider(): array
    {
        return [
            'the user itself' => [self::USER_DN],
            'an identity with full access' => [self::WRITER_DN],
        ];
    }

    #[DataProvider('identityWithoutPolicyAssignmentProvider')]
    public function testOnlyAnAdministratorAssignsAPolicy(string $identity): void
    {
        $client = $this->ldapClient();
        $client->bind(
            $identity,
            self::PASSWORD,
        );

        self::assertSame(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            $this->modifyCode(
                $client,
                [Change::replace(
                    PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                    self::HISTORY_POLICY_DN,
                )],
            ),
        );
    }

    public function testFullWriteAccessDoesNotExtendToAddingAnEntryWithAPolicy(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::WRITER_DN,
            self::PASSWORD,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $client->create(Entry::fromArray(
            'cn=added-user,dc=foo,dc=bar',
            [
                'objectClass' => ['inetOrgPerson'],
                'cn' => ['added-user'],
                'sn' => ['Added'],
                PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY => [self::HISTORY_POLICY_DN],
            ],
        ));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function ungovernedAccountProvider(): array
    {
        return [
            'outside any administrative point' => ['cn=outside-user,dc=foo,dc=bar'],
            'in a branch the specification chops' => ['cn=exempt-user,ou=exempt,ou=secure,dc=foo,dc=bar'],
        ];
    }

    #[DataProvider('ungovernedAccountProvider')]
    public function testADisabledAccountNoPolicyGovernsIsRefusedUntilTheDisableIsDeleted(string $dn): void
    {
        $this->useSubentryPolicyServer();
        $this->disable($dn);

        $disabled = $this->policyBind(
            $dn,
            self::PASSWORD,
        )[0];

        $this->asAdministrator()->sendAndReceive(Operations::modify(
            $dn,
            Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
        ));

        self::assertSame(
            [ResultCode::INVALID_CREDENTIALS, ResultCode::SUCCESS],
            [
                $disabled,
                $this->policyBind(
                    $dn,
                    self::PASSWORD,
                )[0],
            ],
        );
    }

    public function testADisabledAccountNoPolicyGovernsAnswersTheSameForTheRightAndAWrongPassword(): void
    {
        $this->useSubentryPolicyServer(['--report-account-lock']);
        $dn = 'cn=outside-user,dc=foo,dc=bar';
        $this->disable($dn);

        $right = $this->policyBind(
            $dn,
            self::PASSWORD,
        );

        self::assertSame(
            [
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', PwdPolicyError::ACCOUNT_LOCKED],
                $right,
            ],
            [
                $right,
                $this->policyBind(
                    $dn,
                    self::WRONG_PASSWORD,
                ),
            ],
        );
    }

    public function testADisabledAccountNoPolicyGovernsHasItsSessionEndedBeforeItCanChangeItsPassword(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=outside-user,dc=foo,dc=bar';
        $session = $this->buildClient('tcp');
        $session->bind(
            $dn,
            self::PASSWORD,
        );
        $this->disable($dn);

        $this->expectException(NoticeOfDisconnectException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->passwordModifyCode(
            $session,
            self::PASSWORD,
        );
    }

    public function testRecordingBindStateLeavesTheModifyMetadataAsItWas(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=inside-user,ou=secure,dc=foo,dc=bar';
        $before = $this->modifyMetadataOf($dn);

        $this->ldapClient()->bind(
            $dn,
            self::PASSWORD,
        );
        $this->failBinds(
            $dn,
            self::MAX_FAILURE,
        );

        self::assertSame(
            $before,
            $this->modifyMetadataOf($dn),
        );
        $this->expectException(BindException::class);

        $this->ldapClient()->bind(
            $dn,
            self::PASSWORD,
        );
    }

    public function testALockedAccountAnswersAsAnUnknownNameDoes(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=inside-user,ou=secure,dc=foo,dc=bar';
        $this->failBinds(
            $dn,
            self::MAX_FAILURE,
        );

        $unknown = $this->policyBind(
            'cn=nobody,ou=secure,dc=foo,dc=bar',
            self::PASSWORD,
        );

        self::assertSame(
            [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', null],
            $unknown,
        );
        self::assertSame(
            $unknown,
            $this->policyBind(
                $dn,
                self::PASSWORD,
            ),
        );
        self::assertSame(
            $unknown,
            $this->policyBind(
                $dn,
                self::WRONG_PASSWORD,
            ),
        );
    }

    public function testAnUnknownNameWaitsTheDelayOfThePolicySubentryGoverningItsPosition(): void
    {
        $this->useSubentryPolicyServer();
        $started = hrtime(true);

        $unknown = $this->policyBind(
            'cn=nobody,ou=delayed,dc=foo,dc=bar',
            self::PASSWORD,
        );

        self::assertSame(
            [
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', null],
                true,
            ],
            [
                $unknown,
                // The bind's elapsed nanoseconds in seconds, against the one second the governing policy makes a failure wait.
                (hrtime(true) - $started) / 1e9 >= 1.0,
            ],
        );
    }

    public function testAFailedBindWhoseStateTheStorageCannotWriteIsAnsweredBusyLoggedAndUncounted(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                '--max-failure=3',
                '--sqlite-busy-timeout=10',
                '--log',
            ],
        );
        $writer = new PDO('sqlite:' . TestWorker::path('password_policy.sqlite'));
        $writer->exec('BEGIN IMMEDIATE');

        try {
            $refused = $this->policyBind(
                self::USER_DN,
                self::WRONG_PASSWORD,
            );
            $logged = $this->waitForServerOutput('A bind failed to authenticate.');
        } finally {
            $writer->exec('ROLLBACK');
        }

        $administrator = $this->asAdministrator();
        self::assertSame(
            [
                [ResultCode::BUSY, 'The backend storage is too busy to complete the operation.', null],
                true,
                null,
            ],
            [
                $refused,
                str_contains(
                    $logged,
                    'A bind\'s password policy state was not written to its entry.',
                ),
                $administrator->readOrFail(
                    self::USER_DN,
                    [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
                )->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
            ],
        );
    }

    public function testANameSeveralEntriesShareAnswersAsAnUnknownNameAfterTheFailedBindDelay(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--min-delay=1'],
        );
        $this->shareUid(
            'shared',
            self::USER_DN,
            self::WRITER_DN,
        );
        $started = hrtime(true);

        $refused = $this->policyBind(
            'shared',
            self::PASSWORD,
        );

        self::assertSame(
            [
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', null],
                true,
            ],
            [
                $refused,
                (hrtime(true) - $started) / 1e9 >= 1.0,
            ],
        );
    }

    public function testALockedAccountIsReportedInTheResponseControlWhenConfigured(): void
    {
        $this->useSubentryPolicyServer(['--report-account-lock']);
        $dn = 'cn=inside-user,ou=secure,dc=foo,dc=bar';
        $this->failBinds(
            $dn,
            self::MAX_FAILURE,
        );

        foreach ([self::PASSWORD, self::WRONG_PASSWORD] as $password) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', PwdPolicyError::ACCOUNT_LOCKED],
                $this->policyBind(
                    $dn,
                    $password,
                ),
            );
        }
    }

    public function testALockedAccountWaitsTheFailedBindDelayBeforeRefusing(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--min-delay=1', '--max-failure=1'],
        );
        $dn = 'cn=user,dc=foo,dc=bar';
        $this->failBinds(
            $dn,
            1,
        );
        $started = hrtime(true);

        $refused = $this->policyBind(
            $dn,
            self::PASSWORD,
        );

        self::assertGreaterThanOrEqual(
            1.0,
            (hrtime(true) - $started) / 1e9,
        );
        self::assertSame(
            [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', null],
            $refused,
        );
    }

    public function testAnAdministratorUnlocksAnAccountKeepingItsPassword(): void
    {
        $this->lockUser();

        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
        ));

        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAnAdministratorUnlocksAnAccountByDeletingTheLocksValue(): void
    {
        $this->lockUser();
        $administrator = $this->asAdministrator();
        $locked = $administrator->readOrFail(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME)?->firstValue();
        self::assertNotNull($locked);

        $administrator->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::delete(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                $locked,
            ),
        ));

        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAnUnlockAlsoForgetsTheFailuresThatLockedTheAccount(): void
    {
        $this->lockUser();
        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
        ));

        $this->failBinds(
            self::USER_DN,
            self::LOCKING_FAILURES - 1,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAnAdministratorLocksAnAccountByHand(): void
    {
        $this->restartWithLockout();

        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAnAccountAddedDisabledWithAPasswordStaysDisabled(): void
    {
        $dn = 'cn=disabled-user,dc=foo,dc=bar';

        $this->asAdministrator()->create(Entry::fromArray(
            $dn,
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'disabled-user',
                'sn' => 'Disabled',
                'userPassword' => self::PASSWORD,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ],
        ));

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                $dn,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAPasswordResetLeavesADisabledAccountDisabled(): void
    {
        $administrator = $this->asAdministrator();
        $administrator->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));

        $administrator->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                'userPassword',
                'second-pass',
            ),
        ));

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                self::USER_DN,
                'second-pass',
            )[0],
        );
    }

    public function testAResetThatDisablesALockedOutAccountLeavesItDisabled(): void
    {
        $this->lockUser();

        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                'userPassword',
                'second-pass',
            ),
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                self::USER_DN,
                'second-pass',
            )[0],
        );
    }

    public function testSettingTheLockToATimeIsRefused(): void
    {
        try {
            $this->asAdministrator()->sendAndReceive(Operations::modify(
                self::USER_DN,
                Change::replace(
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    '20260101000000Z',
                ),
            ));
            self::fail('A lock time set by a client should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
    }

    public function testATaggedLockIsRefused(): void
    {
        try {
            $this->asAdministrator()->sendAndReceive(Operations::modify(
                self::USER_DN,
                Change::add(
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME . ';x-tag',
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ),
            ));
            self::fail('A tagged lock should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }

        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testFullWriteAccessDoesNotExtendToTheLock(): void
    {
        $this->lockUser();
        $client = $this->ldapClient();
        $client->bind(
            self::WRITER_DN,
            self::PASSWORD,
        );
        $client->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                'description',
                'written by a full-access identity',
            ),
        ));

        try {
            $client->sendAndReceive(Operations::modify(
                self::USER_DN,
                Change::replace(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ));
            self::fail('An unlock by an identity not granted the lock should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testALockedUserCannotUnlockItselfFromASessionBoundBeforeTheLock(): void
    {
        $this->restartWithLockout();
        $session = $this->buildClient('tcp');
        $session->bind(
            self::USER_DN,
            self::PASSWORD,
        );
        $this->failBinds(
            self::USER_DN,
            self::LOCKING_FAILURES,
        );
        $session->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                'description',
                'written while locked',
            ),
        ));

        try {
            $session->sendAndReceive(Operations::modify(
                self::USER_DN,
                Change::replace(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ));
            self::fail('An unlock by the locked identity itself should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAnUnlockGrantUnlocksAnAccountInItsTarget(): void
    {
        $this->lockUser();

        $this->asHelpdesk()->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
        ));

        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAnUnlockGrantDoesNotReachAnotherAttribute(): void
    {
        self::assertSame(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            $this->modifyCode(
                $this->asHelpdesk(),
                [
                    Change::replace(
                        'title',
                        'promoted',
                    ),
                ],
            ),
        );
    }

    public function testTheSelfGrantsDoNotReachAnotherAttribute(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            $this->modifyCode(
                $client,
                [
                    Change::replace(
                        'title',
                        'promoted',
                    ),
                ],
            ),
        );
    }

    public function testASelfModifyOfAPersonalAttributeAndThePasswordTogetherSucceeds(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->modifyCode(
                $client,
                [
                    Change::replace(
                        'displayName',
                        'User',
                    ),
                    Change::replace(
                        'userPassword',
                        self::NEW_PASSWORD,
                    ),
                ],
            ),
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                self::NEW_PASSWORD,
            )[0],
        );
    }

    public function testASelfPasswordChangeNamingThePasswordByOidSucceeds(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            ResultCode::SUCCESS,
            $this->modifyCode(
                $client,
                [
                    Change::replace(
                        '2.5.4.35',
                        self::NEW_PASSWORD,
                    ),
                ],
            ),
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                self::NEW_PASSWORD,
            )[0],
        );
    }

    public function testAnUnlockGrantShowsWhetherAnAccountIsLocked(): void
    {
        $this->lockUser();

        $entry = $this->asHelpdesk()->readOrFail(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
        );

        self::assertNotNull($entry->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME));
    }

    public function testAnUnlockGrantDoesNotReachAnAccountOutsideItsTarget(): void
    {
        $this->restartWithLockout();
        $this->failBinds(
            self::WRITER_DN,
            self::LOCKING_FAILURES,
        );

        try {
            $this->asHelpdesk()->sendAndReceive(Operations::modify(
                self::WRITER_DN,
                Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ));
            self::fail('An unlock outside the granted target should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                self::WRITER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testABindUnderAPolicyThatCannotBeReadIsRefusedAsAWrongPasswordIs(): void
    {
        foreach ([self::PASSWORD, self::WRONG_PASSWORD] as $password) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', null],
                $this->policyBind(
                    self::UNUSABLE_POLICY_DN,
                    $password,
                ),
            );
        }
    }

    public function testAPasswordWriteUnderAPolicyThatCannotBeReadIsRefusedWithOther(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::ADMIN_DN,
            self::PASSWORD,
        );
        $writes = [
            Operations::modify(
                self::UNUSABLE_POLICY_DN,
                Change::replace(
                    'userPassword',
                    'a-fresh-password',
                ),
            ),
            new PasswordModifyRequest(
                userIdentity: self::UNUSABLE_POLICY_DN,
                newPassword: 'a-fresh-password',
            ),
            Operations::modify(
                self::UNUSABLE_POLICY_DN,
                Change::replace('userPassword'),
            ),
        ];

        foreach ($writes as $write) {
            try {
                $client->send($write);
                $this->fail('Expected the password write to be refused.');
            } catch (OperationException $e) {
                $this->assertSame(
                    [ResultCode::OTHER, 'The password policy governing the entry could not be read.'],
                    [$e->getCode(), $e->getMessage()],
                );
            }
        }
    }

    public function testAWriteThatSetsNoPasswordUnderAPolicyThatCannotBeReadSucceeds(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::ADMIN_DN,
            self::PASSWORD,
        );

        $client->send(Operations::modify(
            self::UNUSABLE_POLICY_DN,
            Change::replace(
                'description',
                'still writable',
            ),
        ));

        $this->assertSame(
            ['still writable'],
            $client->read(
                self::UNUSABLE_POLICY_DN,
                ['description'],
            )?->get('description')?->getValues(),
        );
    }

    public function testABindOutsideTheValidityWindowIsRefusedAsLocked(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--report-account-lock'],
        );

        foreach (self::USERS_OUTSIDE_THE_WINDOW as $dn) {
            foreach ([self::PASSWORD, self::WRONG_PASSWORD] as $password) {
                self::assertSame(
                    [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', PwdPolicyError::ACCOUNT_LOCKED],
                    $this->policyBind(
                        $dn,
                        $password,
                    ),
                    $dn,
                );
            }
        }
    }

    public function testABindOutsideTheValidityWindowCarriesNoReasonUnlessLocksAreReported(): void
    {
        foreach (self::USERS_OUTSIDE_THE_WINDOW as $dn) {
            self::assertSame(
                [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', null],
                $this->policyBind(
                    $dn,
                    self::PASSWORD,
                ),
                $dn,
            );
        }
    }

    public function testASeededAccountThatNeverBoundIsIdleOnceItsCreationIsPastTheMaxIdle(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--report-account-lock'],
        );

        self::assertSame(
            [ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.', PwdPolicyError::ACCOUNT_LOCKED],
            $this->policyBind(
                self::CREATED_LONG_AGO_DN,
                self::PASSWORD,
            ),
        );
    }

    public function testASeededAccountThatNeverBoundIsNotIdleWithinTheMaxIdleOfItsCreation(): void
    {
        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::CREATED_BY_SEED_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAnAdministratorMayResetAPasswordToTheCurrentOrAPreviousOne(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::ADMIN_DN,
            self::PASSWORD,
        );

        foreach (['second-pass', self::PASSWORD, self::PASSWORD] as $password) {
            $client->send(Operations::modify(
                self::HISTORY_DN,
                Change::replace(
                    'userPassword',
                    $password,
                ),
            ));
        }

        $client->bind(
            self::HISTORY_DN,
            self::PASSWORD,
        );

        $this->assertSame(
            'dn:' . self::HISTORY_DN,
            $client->whoami(),
        );
    }

    public function testASelfChangeToAPreviousPasswordIsStillRefused(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::HISTORY_DN,
            self::PASSWORD,
        );
        $client->send(Operations::modify(
            self::HISTORY_DN,
            Change::replace(
                'userPassword',
                'second-pass',
            ),
        ));

        try {
            $client->send(Operations::modify(
                self::HISTORY_DN,
                Change::replace(
                    'userPassword',
                    self::PASSWORD,
                ),
            ));
            $this->fail('Expected the reused password to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
    }

    /**
     * @return array<string, array{Change}>
     */
    public static function passwordRemovalProvider(): array
    {
        return [
            'a delete of every value' => [Change::reset('userPassword')],
            'a delete naming the password in cleartext' => [
                Change::delete(
                    'userPassword',
                    self::PASSWORD,
                ),
            ],
            'a replace with no values' => [Change::replace('userPassword')],
        ];
    }

    #[DataProvider('passwordRemovalProvider')]
    public function testARemovedPasswordCannotBeAddedBackByItsOwner(Change $removal): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::HISTORY_DN,
            self::PASSWORD,
        );
        $client->send(Operations::modify(
            self::HISTORY_DN,
            $removal,
        ));

        try {
            $client->send(Operations::modify(
                self::HISTORY_DN,
                Change::add(
                    'userPassword',
                    self::PASSWORD,
                ),
            ));
            $this->fail('Expected the removed password to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
    }

    public function testARemovedPasswordCannotBeSetAgainThroughPasswordModify(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::HISTORY_DN,
            self::PASSWORD,
        );
        $client->send(Operations::modify(
            self::HISTORY_DN,
            Change::reset('userPassword'),
        ));

        try {
            $client->send(new PasswordModifyRequest(
                null,
                null,
                self::PASSWORD,
            ));
            $this->fail('Expected the removed password to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
    }

    public function testANewPasswordAddedAfterARemovalBinds(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::HISTORY_DN,
            self::PASSWORD,
        );
        $client->send(Operations::modify(
            self::HISTORY_DN,
            Change::reset('userPassword'),
        ));
        $client->send(Operations::modify(
            self::HISTORY_DN,
            Change::add(
                'userPassword',
                self::NEW_PASSWORD,
            ),
        ));

        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::HISTORY_DN,
                self::NEW_PASSWORD,
            )[0],
        );
    }

    public function testAPasswordAnAdministratorRemovedCannotBeSetAgainByItsOwner(): void
    {
        $admin = $this->asAdministrator();
        $admin->send(Operations::modify(
            self::HISTORY_DN,
            Change::replace('userPassword'),
        ));
        $admin->send(Operations::modify(
            self::HISTORY_DN,
            Change::replace(
                'userPassword',
                self::NEW_PASSWORD,
            ),
        ));
        $client = $this->ldapClient();
        $client->bind(
            self::HISTORY_DN,
            self::NEW_PASSWORD,
        );

        try {
            $client->send(Operations::modify(
                self::HISTORY_DN,
                Change::replace(
                    'userPassword',
                    self::PASSWORD,
                ),
            ));
            $this->fail('Expected the removed password to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
    }

    public function testAUserResetByAnAdministratorCannotKeepTheTemporaryPasswordByRemovingIt(): void
    {
        $this->asAdministrator()->send(Operations::modify(
            self::RESET_HISTORY_DN,
            Change::replace(
                'userPassword',
                'temporary-pass',
            ),
        ));
        $client = $this->ldapClient();
        $client->bind(
            self::RESET_HISTORY_DN,
            'temporary-pass',
        );
        $client->send(Operations::modify(
            self::RESET_HISTORY_DN,
            Change::reset('userPassword'),
        ));

        try {
            $client->send(Operations::modify(
                self::RESET_HISTORY_DN,
                Change::add(
                    'userPassword',
                    'temporary-pass',
                ),
            ));
            $this->fail('Expected the temporary password to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
        self::assertSame(
            'TRUE',
            $this->asAdministrator()->readOrFail(
                self::RESET_HISTORY_DN,
                [PasswordPolicyOid::NAME_PWD_RESET],
            )->get(PasswordPolicyOid::NAME_PWD_RESET)?->firstValue(),
        );
    }

    /**
     * @return array<string, array{bool, ?string, int, string, string}>
     */
    public static function selfChangeProvider(): array
    {
        return [
            'the right old password' => [
                false,
                self::PASSWORD,
                ResultCode::SUCCESS,
                self::NEW_PASSWORD,
                self::PASSWORD,
            ],
            'a wrong old password' => [
                false,
                self::WRONG_PASSWORD,
                ResultCode::NO_SUCH_ATTRIBUTE,
                self::PASSWORD,
                self::NEW_PASSWORD,
            ],
            'no old password' => [
                false,
                null,
                ResultCode::SUCCESS,
                self::NEW_PASSWORD,
                self::PASSWORD,
            ],
            'the right old password under safe modify' => [
                true,
                self::PASSWORD,
                ResultCode::SUCCESS,
                self::NEW_PASSWORD,
                self::PASSWORD,
            ],
            'a wrong old password under safe modify' => [
                true,
                self::WRONG_PASSWORD,
                ResultCode::INVALID_CREDENTIALS,
                self::PASSWORD,
                self::NEW_PASSWORD,
            ],
            'no old password under safe modify' => [
                true,
                null,
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                self::PASSWORD,
                self::NEW_PASSWORD,
            ],
        ];
    }

    #[DataProvider('selfChangeProvider')]
    public function testASelfChangeIsAnsweredByTheOldPasswordItNames(
        bool $safeModify,
        ?string $oldPassword,
        int $resultCode,
        string $bindingPassword,
        string $refusedPassword,
    ): void {
        if ($safeModify) {
            $this->useSafeModifyServer();
        }
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            $resultCode,
            $this->passwordChangeCode(
                $client,
                $oldPassword,
            ),
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                $bindingPassword,
            )[0],
        );
        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->policyBind(
                self::USER_DN,
                $refusedPassword,
            )[0],
        );
    }

    public function testAnotherIdentityDeletingAPasswordByItsRightCleartextIsRefusedAndChangesNothing(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::WRITER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            $this->passwordChangeCode(
                $client,
                self::PASSWORD,
            ),
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::USER_DN,
                self::PASSWORD,
            )[0],
        );
    }

    public function testAnAccountHoldingAnUndecodableHistoryValueBinds(): void
    {
        self::assertSame(
            [
                ResultCode::SUCCESS,
                ResultCode::INVALID_CREDENTIALS,
            ],
            [
                $this->policyBind(
                    self::MIGRATED_DN,
                    self::PASSWORD,
                )[0],
                $this->policyBind(
                    self::MIGRATED_DN,
                    self::WRONG_PASSWORD,
                )[0],
            ],
        );
    }

    public function testAnAdministratorResetsThePasswordOfAnAccountHoldingAnUndecodableHistoryValue(): void
    {
        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::MIGRATED_DN,
            Change::replace(
                'userPassword',
                'second-pass',
            ),
        ));

        self::assertSame(
            ResultCode::SUCCESS,
            $this->policyBind(
                self::MIGRATED_DN,
                'second-pass',
            )[0],
        );
    }

    public function testASelfChangeOverAnUndecodableHistoryValueStillRecordsTheReplacedPassword(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::MIGRATED_DN,
            self::PASSWORD,
        );
        $client->sendAndReceive(Operations::modify(
            self::MIGRATED_DN,
            Change::replace(
                'userPassword',
                'second-pass',
            ),
        ));

        try {
            $client->sendAndReceive(Operations::modify(
                self::MIGRATED_DN,
                Change::replace(
                    'userPassword',
                    self::PASSWORD,
                ),
            ));
            self::fail('A change back to the replaced password should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
    }

    public function testAUserBoundByUidIsHeldToHistoryOnTheirOwnChange(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            'history-user',
            self::PASSWORD,
        );

        try {
            $client->send(Operations::modify(
                self::HISTORY_DN,
                Change::replace(
                    'userPassword',
                    self::PASSWORD,
                ),
            ));
            $this->fail('Expected the current password to be refused.');
        } catch (OperationException $e) {
            $this->assertSame(
                ResultCode::CONSTRAINT_VIOLATION,
                $e->getCode(),
            );
        }
    }

    public function testAUserBoundByUidLiftsAResetWithTheirOwnChange(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            'reset-user',
            self::PASSWORD,
        );
        $client->send(Operations::modify(
            self::RESET_DN,
            Change::replace(
                'userPassword',
                'a-fresh-password',
            ),
        ));
        $next = $this->buildClient('tcp');
        $next->bind(
            'reset-user',
            'a-fresh-password',
        );

        $this->assertSame(
            [
                'dn:' . self::RESET_DN,
                'dn:' . self::RESET_DN,
            ],
            [
                $client->whoami(),
                $next->whoami(),
            ],
        );
    }

    public function testAWriteAfterABindByUidIsStampedWithTheUsersDn(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=inside-user,ou=secure,dc=foo,dc=bar';
        $this->ldapClient()->bind(
            'inside-user',
            self::PASSWORD,
        );
        $this->ldapClient()->send(Operations::modify(
            $dn,
            Change::replace(
                'description',
                'changed',
            ),
        ));

        $this->assertSame(
            [$dn],
            $this->modifyMetadataOf($dn)[1],
        );
    }

    public function testAnAccountWrittenAfterABindByUidStillLocksOut(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=inside-user,ou=secure,dc=foo,dc=bar';
        $this->ldapClient()->bind(
            'inside-user',
            self::PASSWORD,
        );
        $this->ldapClient()->send(Operations::modify(
            $dn,
            Change::replace(
                'description',
                'changed',
            ),
        ));
        $this->failBinds(
            $dn,
            self::MAX_FAILURE,
        );

        $this->expectException(BindException::class);

        $this->ldapClient()->bind(
            $dn,
            self::PASSWORD,
        );
    }

    public function testAnEntryAddedAfterABindByUidIsStampedWithTheCreatorsDn(): void
    {
        $this->useSubentryPolicyServer();
        $dn = 'cn=added,dc=foo,dc=bar';
        $this->ldapClient()->bind(
            'admin',
            self::PASSWORD,
        );
        $this->ldapClient()->create(Entry::fromArray(
            $dn,
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'added',
                'sn' => 'Added',
            ],
        ));
        $this->ldapClient()->bind(
            'cn=outside-user,dc=foo,dc=bar',
            self::PASSWORD,
        );
        $entry = $this->ldapClient()->read(
            $dn,
            [
                'creatorsName',
                'modifiersName',
            ],
        );

        $this->assertSame(
            [
                [self::ADMIN_DN],
                [self::ADMIN_DN],
            ],
            [
                $entry?->get('creatorsName')?->getValues(),
                $entry?->get('modifiersName')?->getValues(),
            ],
        );
    }

    public function testAFailingCompanionChangeDoesNotRevealWhetherAPasswordWasUsed(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::ADMIN_DN,
            self::PASSWORD,
        );
        $client->send(Operations::modify(
            self::HISTORY_DN,
            Change::replace(
                'userPassword',
                'second-pass',
            ),
        ));
        $answers = [];

        foreach (['second-pass', self::PASSWORD, 'never-used'] as $guess) {
            try {
                $client->send(Operations::modify(
                    self::HISTORY_DN,
                    Change::replace(
                        'userPassword',
                        $guess,
                    ),
                    Change::delete(
                        'description',
                        'no-such-value',
                    ),
                ));
                $this->fail('Expected the companion change to fail the whole modify.');
            } catch (OperationException $e) {
                $answers[$guess] = $e->getCode();
            }
        }

        $this->assertSame(
            [
                'second-pass' => ResultCode::NO_SUCH_ATTRIBUTE,
                self::PASSWORD => ResultCode::NO_SUCH_ATTRIBUTE,
                'never-used' => ResultCode::NO_SUCH_ATTRIBUTE,
            ],
            $answers,
        );
    }

    public function testAWrongOldPasswordToPasswordModifyLocksTheAccountThenRefusesTheRightOne(): void
    {
        $this->restartWithLockout();
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        $answers = [
            $this->passwordModifyCode(
                $client,
                self::WRONG_PASSWORD,
            ),
            $this->passwordModifyCode(
                $client,
                self::WRONG_PASSWORD,
            ),
            $this->passwordModifyCode(
                $client,
                self::PASSWORD,
            ),
        ];

        self::assertSame(
            [
                ResultCode::INVALID_CREDENTIALS,
                ResultCode::INVALID_CREDENTIALS,
                ResultCode::INVALID_CREDENTIALS,
            ],
            $answers,
        );
        self::assertNotNull($this->asAdministrator()->readOrFail(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME));
    }

    public function testAWrongSafeModifyPasswordIsRefusedBeforeHistoryAndCountsTowardLockout(): void
    {
        $this->asAdministrator()->send(Operations::modify(
            'cn=history-policy,dc=foo,dc=bar',
            Change::replace(
                PasswordPolicyOid::NAME_PWD_SAFE_MODIFY,
                'TRUE',
            ),
            Change::replace(
                PasswordPolicyOid::NAME_PWD_LOCKOUT,
                'TRUE',
            ),
            Change::replace(
                PasswordPolicyOid::NAME_PWD_MAX_FAILURE,
                (string) self::LOCKING_FAILURES,
            ),
        ));
        $client = $this->ldapClient();
        $client->bind(
            self::HISTORY_DN,
            self::PASSWORD,
        );

        $answers = [
            $this->passwordChangeCode(
                $client,
                self::WRONG_PASSWORD,
                self::HISTORY_DN,
                self::PASSWORD,
            ),
            $this->passwordChangeCode(
                $client,
                self::WRONG_PASSWORD,
                self::HISTORY_DN,
            ),
        ];

        self::assertSame(
            [
                ResultCode::INVALID_CREDENTIALS,
                ResultCode::INVALID_CREDENTIALS,
            ],
            $answers,
        );
        self::assertNotNull($this->asAdministrator()->readOrFail(
            self::HISTORY_DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME));
    }

    public function testAWrongOldPasswordRecordsNoFailureWithoutLockoutOrDelay(): void
    {
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->passwordModifyCode(
                $client,
                self::WRONG_PASSWORD,
            ),
        );
        self::assertNull($this->asAdministrator()->readOrFail(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME));
    }

    public function testWrongSelfPasswordDeletesLockTheAccountThenRefuseTheRightOne(): void
    {
        $this->restartWithLockout();
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        $answers = [];
        foreach (['guess-1', 'guess-2', self::PASSWORD] as $guess) {
            $answers[] = $this->modifyCode(
                $client,
                [self::passwordDelete($guess)],
            );
        }

        self::assertSame(
            [
                ResultCode::NO_SUCH_ATTRIBUTE,
                ResultCode::NO_SUCH_ATTRIBUTE,
                ResultCode::INVALID_CREDENTIALS,
            ],
            $answers,
        );
        self::assertNotNull($this->asAdministrator()->readOrFail(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME));
    }

    public function testAWrongSelfPasswordDeleteBehindAFailingChangeIsNotCounted(): void
    {
        $this->restartWithLockout();
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        $answers = [];
        foreach (['guess-1', 'guess-2'] as $guess) {
            $answers[] = $this->modifyCode(
                $client,
                [
                    Change::delete(
                        'description',
                        'no-such-value',
                    ),
                    self::passwordDelete($guess),
                ],
            );
        }

        self::assertSame(
            [
                ResultCode::NO_SUCH_ATTRIBUTE,
                ResultCode::NO_SUCH_ATTRIBUTE,
            ],
            $answers,
        );
        self::assertNull($this->asAdministrator()->readOrFail(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME));
    }

    public function testAProxiedSelfPasswordDeleteCountsTowardTheTargetsLockout(): void
    {
        $this->restartWithLockout();
        $admin = $this->asAdministrator();
        $proxy = Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::USER_DN));

        $answers = [];
        foreach (['guess-1', 'guess-2'] as $guess) {
            $answers[] = $this->modifyCode(
                $admin,
                [self::passwordDelete($guess)],
                $proxy,
            );
        }

        self::assertSame(
            [
                ResultCode::NO_SUCH_ATTRIBUTE,
                ResultCode::NO_SUCH_ATTRIBUTE,
            ],
            $answers,
        );
        self::assertNotNull($admin->readOrFail(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME));
    }

    public function testAPreHashedSelfPasswordDeleteIsRefusedWithoutCountingAFailure(): void
    {
        $this->restartWithLockout();
        $client = $this->ldapClient();
        $client->bind(
            self::USER_DN,
            self::PASSWORD,
        );

        $answers = [];
        foreach (['{SSHA}Z3Vlc3Mtb25l', '{SSHA}Z3Vlc3MtdHdv'] as $guess) {
            $answers[] = $this->modifyCode(
                $client,
                [self::passwordDelete($guess)],
            );
        }

        self::assertSame(
            [
                ResultCode::CONSTRAINT_VIOLATION,
                ResultCode::CONSTRAINT_VIOLATION,
            ],
            $answers,
        );
        self::assertNull($this->asAdministrator()->readOrFail(
            self::USER_DN,
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
        )->get(PasswordPolicyOid::NAME_PWD_FAILURE_TIME));
    }

    public function testAnAdministratorProxyingAsAUserMayNotNameAPreHashedPassword(): void
    {
        self::assertSame(
            ResultCode::CONSTRAINT_VIOLATION,
            $this->modifyCode(
                $this->asAdministrator(),
                [Change::add(
                    'userPassword',
                    '{SSHA}Z3Vlc3Mtb25l',
                )],
                Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::USER_DN)),
            ),
        );
    }

    private function restartWithLockout(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--max-failure=' . self::LOCKING_FAILURES],
        );
    }

    private function useSafeModifyServer(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--safe-modify'],
        );
    }

    /**
     * The result of changing an entry's password, naming the old one by a delete unless it is null.
     */
    private function passwordChangeCode(
        LdapClient $client,
        ?string $oldPassword,
        string $dn = self::USER_DN,
        string $newPassword = self::NEW_PASSWORD,
    ): int {
        $changes = $oldPassword === null
            ? [
                Change::replace(
                    'userPassword',
                    $newPassword,
                ),
            ]
            : [
                Change::delete(
                    'userPassword',
                    $oldPassword,
                ),
                Change::add(
                    'userPassword',
                    $newPassword,
                ),
            ];

        try {
            $client->send(Operations::modify(
                $dn,
                ...$changes,
            ));
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }

    private static function passwordDelete(string $value): Change
    {
        return Change::delete(
            'userPassword',
            $value,
        );
    }

    /**
     * @param non-empty-list<Change> $changes
     */
    private function modifyCode(
        LdapClient $client,
        array $changes,
        Control ...$controls,
    ): int {
        try {
            $client->send(
                Operations::modify(
                    self::USER_DN,
                    ...$changes,
                ),
                ...$controls,
            );
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }

    /**
     * The result of a Password Modify of the bound identity's own password.
     */
    private function passwordModifyCode(
        LdapClient $client,
        string $oldPassword,
    ): int {
        try {
            $client->send(new PasswordModifyRequest(
                null,
                $oldPassword,
                self::NEW_PASSWORD,
            ));
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }

    private function disable(string $dn): void
    {
        $this->asAdministrator()->sendAndReceive(Operations::modify(
            $dn,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));
    }

    private function lockUser(): void
    {
        $this->restartWithLockout();
        $this->failBinds(
            self::USER_DN,
            self::LOCKING_FAILURES,
        );
    }

    private function asAdministrator(): LdapClient
    {
        $client = $this->ldapClient();
        $client->bind(
            self::ADMIN_DN,
            self::PASSWORD,
        );

        return $client;
    }

    private function asHelpdesk(): LdapClient
    {
        $client = $this->ldapClient();
        $client->bind(
            self::HELPDESK_DN,
            self::PASSWORD,
        );

        return $client;
    }

    /**
     * @return array{array<string>|null, array<string>|null}
     */
    private function modifyMetadataOf(string $dn): array
    {
        $this->ldapClient()->bind(
            'cn=outside-user,dc=foo,dc=bar',
            self::PASSWORD,
        );
        $entry = $this->ldapClient()->read(
            $dn,
            [
                'modifyTimestamp',
                'modifiersName',
            ],
        );

        return [
            $entry?->get('modifyTimestamp')?->getValues(),
            $entry?->get('modifiersName')?->getValues(),
        ];
    }
}
