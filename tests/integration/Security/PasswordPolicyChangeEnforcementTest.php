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

use DateInterval;
use DateTimeImmutable;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Control\PwdPolicyResponseControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Response\PasswordModifyResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerProvider;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\PasswordPolicyResponseInterceptor;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\TestCase;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

/**
 * In-process integration of RFC 3062 password-modify policy enforcement.
 */
final class PasswordPolicyChangeEnforcementTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const OLD_PASSWORD = '12345';

    private FrozenClock $clock;

    private StorageReadBackend $backend;

    private PasswordPolicyContext $context;

    private ?LdapMessageResponse $response = null;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
    }

    public function test_reused_password_is_rejected_with_history_control(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 5)),
            [PasswordPolicyOid::NAME_PWD_HISTORY => $this->historyValue('previous-pass')],
        );

        $this->handle(
            $handler,
            $this->request(self::OLD_PASSWORD, 'previous-pass'),
            $this->selfToken(),
        );

        $this->assertResultCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->assertControlError(PwdPolicyError::PASSWORD_IN_HISTORY);
    }

    /**
     * draft-behera-11 §8.2.6 checks the current password attribute as well as the history.
     */
    public function test_setting_the_current_password_again_is_rejected(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 5)),
        );

        $this->handle(
            $handler,
            $this->request(self::OLD_PASSWORD, self::OLD_PASSWORD),
            $this->selfToken(),
        );

        $this->assertResultCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->assertControlError(PwdPolicyError::PASSWORD_IN_HISTORY);
    }

    /**
     * §8.2.7 retains the replaced password, so the immediately previous one cannot come straight back.
     */
    public function test_the_password_being_replaced_is_what_enters_history(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 3)),
        );

        $this->handle(
            $handler,
            $this->request(self::OLD_PASSWORD, 'a-fresh-password'),
            $this->selfToken(),
        );
        $this->assertResultCode(ResultCode::SUCCESS);

        $this->handle(
            $handler,
            $this->request('a-fresh-password', self::OLD_PASSWORD),
            $this->selfToken(),
        );

        $this->assertResultCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->assertControlError(PwdPolicyError::PASSWORD_IN_HISTORY);
    }

    public function test_change_within_min_age_is_rejected(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(change: new PasswordChangeRules(minAge: 3600)),
            [PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(30)],
        );

        $this->handle(
            $handler,
            $this->request(self::OLD_PASSWORD, 'a-fresh-password'),
            $this->selfToken(),
        );

        $this->assertResultCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->assertControlError(PwdPolicyError::PASSWORD_TOO_YOUNG);
    }

    /**
     * draft-behera-11 §7.8: an administrative reset stamps pwdChangedTime, so without the waiver pwdMinAge
     * refuses the one operation §8.1.2.2 leaves the account.
     */
    public function test_a_must_change_identity_may_change_within_min_age(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(change: new PasswordChangeRules(
                minAge: 3600,
                mustChange: true,
            )),
            [
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME => $this->minutesAgo(30),
                PasswordPolicyOid::NAME_PWD_RESET => 'TRUE',
            ],
        );

        $this->handle(
            $handler,
            $this->request(self::OLD_PASSWORD, 'a-fresh-password'),
            $this->selfToken(),
        );

        $this->assertResultCode(ResultCode::SUCCESS);
    }

    public function test_safe_modify_without_old_password_is_rejected(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(change: new PasswordChangeRules(safeModify: true)),
        );

        $this->handle(
            $handler,
            $this->request(null, 'a-fresh-password'),
            $this->selfToken(),
        );

        $this->assertResultCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
        $this->assertControlError(PwdPolicyError::MUST_SUPPLY_OLD_PASSWORD);
    }

    public function test_self_change_blocked_when_not_allowed(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(change: new PasswordChangeRules(allowUserChange: false)),
        );

        $this->handle(
            $handler,
            $this->request(self::OLD_PASSWORD, 'a-fresh-password'),
            $this->selfToken(),
        );

        $this->assertResultCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
        $this->assertControlError(PwdPolicyError::PASSWORD_MOD_NOT_ALLOWED);
    }

    public function test_successful_change_persists_password_and_clears_reset(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 3)),
            [PasswordPolicyOid::NAME_PWD_RESET => 'TRUE'],
        );

        $this->handle(
            $handler,
            $this->request(self::OLD_PASSWORD, 'a-fresh-password'),
            $this->selfToken(),
        );

        self::assertInstanceOf(
            PasswordModifyResponse::class,
            $this->handledResponse()->getResponse(),
        );

        $entry = $this->backend->get(new Dn(self::USER_DN));
        self::assertNotNull($entry);
        self::assertTrue(
            $this->fromContainer(PasswordStorageService::class)->verify(
                'a-fresh-password',
                (string) $entry->get('userPassword')?->firstValue(),
            ),
            'The new password should be persisted and verifiable.',
        );
        self::assertNotNull($entry->get(PasswordPolicyOid::NAME_PWD_CHANGED_TIME));
        self::assertNotNull($entry->get(PasswordPolicyOid::NAME_PWD_HISTORY));
        self::assertNull(
            $entry->get(PasswordPolicyOid::NAME_PWD_RESET),
            'pwdReset should be cleared after a successful change.',
        );
    }

    public function test_a_password_change_stores_pwd_changed_time_to_the_microsecond(): void
    {
        $this->clock->setTo(new DateTimeImmutable('2026-05-20T12:00:00.123456Z'));
        $handler = $this->handlerFor(new PasswordPolicy());

        $this->handle(
            $handler,
            $this->request(
                self::OLD_PASSWORD,
                'a-fresh-password',
            ),
            $this->selfToken(),
        );

        self::assertSame(
            '20260520120000.123456Z',
            $this->backend
                ->get(new Dn(self::USER_DN))
                ?->get(PasswordPolicyOid::NAME_PWD_CHANGED_TIME)
                ?->firstValue(),
        );
    }

    public function test_a_password_change_stores_the_history_time_to_the_microsecond(): void
    {
        $this->clock->setTo(new DateTimeImmutable('2026-05-20T12:00:00.123456Z'));
        $handler = $this->handlerFor(new PasswordPolicy(quality: new PasswordQualityRules(inHistory: 3)));

        $this->handle(
            $handler,
            $this->request(
                self::OLD_PASSWORD,
                'a-fresh-password',
            ),
            $this->selfToken(),
        );

        self::assertStringStartsWith(
            '20260520120000.123456Z#',
            (string) $this->backend
                ->get(new Dn(self::USER_DN))
                ?->get(PasswordPolicyOid::NAME_PWD_HISTORY)
                ?->firstValue(),
        );
    }

    public function test_admin_reset_sets_pwd_reset_when_policy_requires_change(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(change: new PasswordChangeRules(mustChange: true)),
        );

        $this->handle(
            $handler,
            $this->request(
                null,
                'admin-set-password',
                self::USER_DN,
            ),
            $this->adminToken(),
        );

        self::assertInstanceOf(
            PasswordModifyResponse::class,
            $this->handledResponse()->getResponse(),
        );

        $entry = $this->backend->get(new Dn(self::USER_DN));
        self::assertSame(
            'TRUE',
            $entry?->get(PasswordPolicyOid::NAME_PWD_RESET)?->firstValue(),
            'An administrative reset under pwdMustChange must force a password change.',
        );
    }

    public function test_a_generated_reset_is_as_long_as_the_policy_minimum(): void
    {
        $handler = $this->handlerFor(new PasswordPolicy(quality: new PasswordQualityRules(minLength: 24)));

        $this->handle(
            $handler,
            new LdapMessageRequest(
                1,
                new PasswordModifyRequest(
                    self::USER_DN,
                    null,
                    null,
                ),
            ),
            $this->adminToken(),
        );
        $response = $this->handledResponse()->getResponse();

        self::assertInstanceOf(
            PasswordModifyResponse::class,
            $response,
        );
        self::assertSame(
            24,
            strlen((string) $response->getGeneratedPassword()),
        );
    }

    public function test_self_change_clears_pwd_reset_even_under_must_change_policy(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(change: new PasswordChangeRules(mustChange: true)),
            [PasswordPolicyOid::NAME_PWD_RESET => 'TRUE'],
        );

        $this->handle(
            $handler,
            $this->request(
                self::OLD_PASSWORD,
                'a-fresh-password',
            ),
            $this->selfToken(),
        );

        $entry = $this->backend->get(new Dn(self::USER_DN));
        self::assertNull(
            $entry?->get(PasswordPolicyOid::NAME_PWD_RESET),
            'A self-change satisfies the reset requirement and must clear pwdReset.',
        );
    }

    public function test_self_change_lifts_the_session_must_change_restriction(): void
    {
        $handler = $this->handlerFor(
            new PasswordPolicy(),
            [PasswordPolicyOid::NAME_PWD_RESET => 'TRUE'],
        );

        $token = $this->selfToken();
        $token->markMustChangePassword();

        $this->handle(
            $handler,
            $this->request(
                self::OLD_PASSWORD,
                'a-fresh-password',
            ),
            $token,
        );

        self::assertInstanceOf(
            PasswordModifyResponse::class,
            $this->handledResponse()->getResponse(),
        );
        self::assertFalse(
            $token->mustChangePassword(),
            'A successful self-change must lift the session restriction without a rebind.',
        );
    }

    protected function makeServerOptions(): ServerOptions
    {
        return TestServerOptions::cheaplyHashed();
    }

    /**
     * @param array<string, string> $extra
     */
    private function handlerFor(
        PasswordPolicy $policy,
        array $extra = [],
    ): ServerProtocolHandlerInterface {
        $options = TestServerOptions::cheaplyHashed()->setAclRules(
            AclRules::default()->with(RulePresets::credentialProtection(Subject::dn(self::ADMIN_DN))),
        );
        $options->getInitialSettings()->setPasswordPolicy($policy);
        $container = $this->containerFor(
            EntryFixture::inMemoryStorage(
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
                        'userPassword' => [self::OLD_PASSWORD],
                    ] + $extra,
                ),
            ),
            $options,
            [ClockInterface::class => $this->clock],
        );
        $this->backend = $container->get(StorageReadBackend::class);
        $connection = $container->forConnection(
            $this->createMock(Socket::class),
            new ConnectionContext(),
        );
        $this->context = $connection->get(PasswordPolicyContext::class);
        $this->context->setResponseRequested(true);

        return $connection->get(ProtocolHandlerProvider::class)->get(new ServerRequestContext(new LdapMessageRequest(
            1,
            new PasswordModifyRequest(),
        )));
    }

    private function handle(
        ServerProtocolHandlerInterface $handler,
        LdapMessageRequest $request,
        TokenInterface $token,
    ): void {
        $stream = $handler->handleRequest($request, $token);
        $messages = [...$stream->messages];
        self::assertCount(1, $messages);
        $this->response = (new PasswordPolicyResponseInterceptor($this->context))->intercept($messages[0]);
    }

    private function handledResponse(): LdapMessageResponse
    {
        self::assertNotNull($this->response);

        return $this->response;
    }

    private function request(
        ?string $oldPassword,
        string $newPassword,
        ?string $userIdentity = null,
    ): LdapMessageRequest {
        return new LdapMessageRequest(
            1,
            new PasswordModifyRequest(
                $userIdentity,
                $oldPassword,
                $newPassword,
            ),
        );
    }

    private function selfToken(): BindToken
    {
        return BindToken::fromDn(self::USER_DN);
    }

    private function adminToken(): BindToken
    {
        return BindToken::fromDn(self::ADMIN_DN);
    }

    private function minutesAgo(int $minutes): string
    {
        return GeneralizedTime::format(
            $this->clock
                ->now()
                ->sub(new DateInterval(sprintf('PT%dM', $minutes))),
        );
    }

    private function historyValue(string $plaintext): string
    {
        return HistoryEntry::forStoredPassword(
            $this->clock->now(),
            '{BCRYPT}' . password_hash($plaintext, PASSWORD_BCRYPT, ['cost' => 4]),
        )->encode();
    }

    private function assertResultCode(int $expected): void
    {
        $response = $this->handledResponse()->getResponse();
        self::assertInstanceOf(
            LdapResult::class,
            $response,
        );
        self::assertSame(
            $expected,
            $response->getResultCode(),
        );
    }

    private function assertControlError(int $expectedError): void
    {
        $control = $this->handledResponse()->controls()->getByClass(PwdPolicyResponseControl::class);
        self::assertInstanceOf(
            PwdPolicyResponseControl::class,
            $control,
        );
        self::assertSame(
            $expectedError,
            $control->getError(),
        );
    }
}
