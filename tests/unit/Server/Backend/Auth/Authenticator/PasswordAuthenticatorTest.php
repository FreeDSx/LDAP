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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\Authenticator;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AmbiguousBindNameException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\PasswordAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\FixedPasswordStorageSelector;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

use function str_repeat;

final class PasswordAuthenticatorTest extends TestCase
{
    use ServerContainerTrait;

    private const ALICE_UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    /**
     * Low enough to keep the suite quick, high enough to stay well clear of measurement noise.
     */
    private const CHEAP_BCRYPT_COST = 8;

    /**
     * Timings are taken as a best-of, since scheduling noise can only ever add to a measurement.
     */
    private const TIMING_SAMPLES = 5;

    /**
     * A skipped comparison lands near zero rather than near parity, so the bar sits far below parity to leave
     * scheduling noise no way to reach it.
     */
    private const MIN_COMPARISON_COST_RATIO = 0.1;

    private BindNameResolverInterface&MockObject $mockResolver;

    private ReadBackendInterface&MockObject $mockBackend;

    protected function setUp(): void
    {
        $this->mockResolver = $this->createMock(BindNameResolverInterface::class);
        $this->mockBackend = $this->createMock(ReadBackendInterface::class);
    }

    public function test_throws_when_entry_not_found(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject(null)->authenticate('cn=Unknown,dc=example,dc=com', 'secret');
    }

    public function test_a_password_is_checked_against_the_entry_given_without_looking_the_name_up(): void
    {
        $this->mockResolver
            ->expects(self::never())
            ->method('resolve');

        $token = $this->subject()->authenticateEntry(
            'alice',
            'secret',
            self::storedAlice(),
        );

        self::assertSame(
            ['cn=Alice,dc=example,dc=com', 'alice'],
            [$token->getResolvedDn()->toString(), $token->getUsername()],
        );
    }

    public function test_no_entry_given_is_refused_without_looking_the_name_up(): void
    {
        $this->mockResolver
            ->expects(self::never())
            ->method('resolve');

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject()->authenticateEntry(
            'alice',
            'secret',
            null,
        );
    }

    public function test_the_identity_is_pinned_to_the_entry_whose_password_was_checked(): void
    {
        $token = $this->subject(self::storedAlice())->authenticate(
            'alice',
            'secret',
        );

        self::assertInstanceOf(
            BindToken::class,
            $token,
        );
        self::assertSame(
            self::ALICE_UUID,
            $token->getEntryPin()?->entryUuid,
        );
    }

    public function test_the_identity_is_left_unpinned_when_the_entry_has_no_entry_uuid(): void
    {
        $token = $this->subject(new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute(
                'userPassword',
                'secret',
            ),
        ))->authenticate(
            'alice',
            'secret',
        );

        self::assertInstanceOf(
            BindToken::class,
            $token,
        );
        self::assertNull($token->getEntryPin());
    }

    public function test_an_ambiguous_name_is_refused_as_invalid_credentials_carrying_the_ambiguity(): void
    {
        $refusal = null;

        try {
            $this->ambiguousAuthenticator($this->fromContainer(
                PasswordStorageService::class,
                options: TestServerOptions::cheaplyHashed(),
            ))->authenticate(
                'dup',
                'secret',
            );
        } catch (OperationException $e) {
            $refusal = $e;
        }

        self::assertSame(
            [ResultCode::INVALID_CREDENTIALS, AmbiguousBindNameException::class],
            [$refusal?->getCode(), get_debug_type($refusal?->getPrevious())],
        );
    }

    public function test_a_name_matching_several_entries_is_refused_at_the_cost_of_a_comparison(): void
    {
        $passwordStorage = $this->measurablePasswordStorage();
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute(
                'userPassword',
                $passwordStorage->encode('secret'),
            ),
        );

        $compared = self::timeRefusedBind($this->authenticatorFor(
            $entry,
            $passwordStorage,
        ));
        $ambiguous = self::timeRefusedBind($this->ambiguousAuthenticator($passwordStorage));

        self::assertGreaterThan(
            $compared * self::MIN_COMPARISON_COST_RATIO,
            $ambiguous,
        );
    }

    public function test_get_sasl_identity_returns_null_for_a_name_matching_several_entries(): void
    {
        self::assertNull($this->ambiguousAuthenticator($this->fromContainer(
            PasswordStorageService::class,
            options: TestServerOptions::cheaplyHashed(),
        ))->getSaslIdentity(
            'dup',
            MechanismName::PLAIN,
        ));
    }

    public function test_a_password_holding_a_nul_byte_is_refused_as_invalid_credentials_when_no_entry_is_found(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject(null)->authenticate(
            'cn=Unknown,dc=example,dc=com',
            "pass\0word",
        );
    }

    public function test_a_password_over_the_length_limit_is_refused_as_invalid_credentials_even_when_it_matches(): void
    {
        $password = str_repeat(
            'a',
            513,
        );
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute(
                'userPassword',
                $password,
            ),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject($entry)->authenticate(
            'cn=Alice,dc=example,dc=com',
            $password,
        );
    }

    public function test_throws_when_entry_has_no_user_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject($entry)->authenticate('cn=Alice,dc=example,dc=com', 'secret');
    }

    public function test_returns_token_for_correct_plain_text_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', 'secret'),
        );

        $token = $this->subject($entry)->authenticate('cn=Alice,dc=example,dc=com', 'secret');

        self::assertInstanceOf(BindToken::class, $token);
        self::assertSame('cn=Alice,dc=example,dc=com', $token->getUsername());
        self::assertSame('cn=Alice,dc=example,dc=com', $token->getResolvedDn()->toString());
    }

    public function test_throws_for_wrong_plain_text_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', 'secret'),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject($entry)->authenticate('cn=Alice,dc=example,dc=com', 'wrong');
    }

    public function test_returns_token_for_correct_sha_password(): void
    {
        $hashed = '{SHA}' . base64_encode(sha1('mypassword', true));
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        $token = $this->subject($entry)->authenticate('cn=Test,dc=example,dc=com', 'mypassword');

        self::assertInstanceOf(BindToken::class, $token);
    }

    public function test_throws_for_wrong_sha_password(): void
    {
        $hashed = '{SHA}' . base64_encode(sha1('mypassword', true));
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject($entry)->authenticate('cn=Test,dc=example,dc=com', 'wrong');
    }

    public function test_returns_token_for_correct_ssha_password(): void
    {
        $salt = 'salt';
        $hashed = '{SSHA}' . base64_encode(sha1('mypassword' . $salt, true) . $salt);
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        $token = $this->subject($entry)->authenticate('cn=Test,dc=example,dc=com', 'mypassword');

        self::assertInstanceOf(BindToken::class, $token);
    }

    public function test_throws_for_wrong_ssha_password(): void
    {
        $salt = 'salt';
        $hashed = '{SSHA}' . base64_encode(sha1('mypassword' . $salt, true) . $salt);
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject($entry)->authenticate('cn=Test,dc=example,dc=com', 'wrong');
    }

    public function test_returns_token_for_correct_md5_password(): void
    {
        $hashed = '{MD5}' . base64_encode(md5('mypassword', true));
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        $token = $this->subject($entry)->authenticate('cn=Test,dc=example,dc=com', 'mypassword');

        self::assertInstanceOf(BindToken::class, $token);
    }

    public function test_throws_for_wrong_md5_password(): void
    {
        $hashed = '{MD5}' . base64_encode(md5('mypassword', true));
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject($entry)->authenticate('cn=Test,dc=example,dc=com', 'wrong');
    }

    public function test_returns_token_for_correct_smd5_password(): void
    {
        $salt = 'salt';
        $hashed = '{SMD5}' . base64_encode(md5('mypassword' . $salt, true) . $salt);
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        $token = $this->subject($entry)->authenticate('cn=Test,dc=example,dc=com', 'mypassword');

        self::assertInstanceOf(BindToken::class, $token);
    }

    public function test_throws_for_wrong_smd5_password(): void
    {
        $salt = 'salt';
        $hashed = '{SMD5}' . base64_encode(md5('mypassword' . $salt, true) . $salt);
        $entry = new Entry(
            new Dn('cn=Test,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject($entry)->authenticate('cn=Test,dc=example,dc=com', 'wrong');
    }

    public function test_resolved_dn_is_the_entry_dn_not_the_raw_bind_name(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', 'secret'),
        );

        $token = $this->subject($entry)->authenticate('uid=alice', 'secret');

        self::assertSame('uid=alice', $token->getUsername());
        self::assertSame('cn=Alice,dc=example,dc=com', $token->getResolvedDn()->toString());
    }

    public function test_get_sasl_identity_returns_null_when_entry_not_found(): void
    {
        self::assertNull(
            $this->subject()->getSaslIdentity('unknown', MechanismName::SCRAM_SHA256),
        );
    }

    public function test_get_sasl_identity_returns_null_when_entry_has_no_user_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
        );

        self::assertNull(
            $this->subject($entry)->getSaslIdentity('cn=Alice,dc=example,dc=com', MechanismName::SCRAM_SHA256),
        );
    }

    public function test_get_sasl_identity_returns_identity_with_plaintext_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', 'secret'),
        );

        $identity = $this->subject($entry)->getSaslIdentity('alice', MechanismName::SCRAM_SHA256);

        self::assertInstanceOf(SaslIdentity::class, $identity);
        self::assertSame(
            ['secret'],
            $identity->passwords,
        );
        self::assertSame(
            'secret',
            $identity->sharedSecret(),
        );
        self::assertSame('cn=Alice,dc=example,dc=com', $identity->resolvedDn->toString());
    }

    public function test_get_sasl_identity_carries_every_usable_stored_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute(
                'userPassword',
                'first',
                '',
                'second',
            ),
        );

        $identity = $this->subject($entry)->getSaslIdentity(
            'alice',
            MechanismName::PLAIN,
        );

        self::assertInstanceOf(
            SaslIdentity::class,
            $identity,
        );
        self::assertSame(
            ['first', 'second'],
            $identity->passwords,
        );
    }

    /**
     * A mechanism keying on the stored value would otherwise make the hash itself the password.
     */
    public function test_get_sasl_identity_returns_null_for_a_hashed_password(): void
    {
        $hashed = '{SHA}' . base64_encode(sha1('secret', true));
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        self::assertNull($this->subject($entry)->getSaslIdentity(
            'alice',
            MechanismName::CRAM_MD5,
        ));
    }

    public function test_get_sasl_identity_gives_scram_the_stored_values_of_a_one_way_hash(): void
    {
        $hashed = '{SHA}' . base64_encode(sha1(
            'secret',
            true,
        ));
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute(
                'userPassword',
                $hashed,
            ),
        );

        self::assertSame(
            [$hashed],
            $this->subject($entry)->getSaslIdentity(
                'alice',
                MechanismName::SCRAM_SHA256,
            )?->passwords,
        );
    }

    public function test_get_sasl_identity_recovers_a_clear_value_as_the_shared_secret(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', '{CLEAR}secret'),
        );

        $identity = $this->subject($entry)->getSaslIdentity('alice', MechanismName::SCRAM_SHA256);

        self::assertInstanceOf(SaslIdentity::class, $identity);
        self::assertSame(
            ['{CLEAR}secret'],
            $identity->passwords,
        );
        self::assertSame(
            'secret',
            $identity->sharedSecret(),
        );
    }

    public function test_get_sasl_identity_recovers_the_cleartext_alias_as_the_shared_secret(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', '{CLEARTEXT}secret'),
        );

        $identity = $this->subject($entry)->getSaslIdentity('alice', MechanismName::CRAM_MD5);

        self::assertInstanceOf(SaslIdentity::class, $identity);
        self::assertSame(
            'secret',
            $identity->sharedSecret(),
        );
    }

    public function test_get_sasl_identity_returns_null_for_a_clear_value_with_no_payload(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', '{CLEAR}'),
        );

        self::assertNull(
            $this->subject($entry)->getSaslIdentity('alice', MechanismName::CRAM_MD5),
        );
    }

    public function test_get_sasl_identity_returns_null_for_a_password_under_an_unsupported_scheme(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute(
                'userPassword',
                '{SSHA256}' . base64_encode(hash(
                    'sha256',
                    'secret',
                    true,
                )),
            ),
        );

        self::assertNull($this->subject($entry)->getSaslIdentity(
            'alice',
            MechanismName::CRAM_MD5,
        ));
    }

    public function test_get_sasl_identity_never_gives_cram_md5_a_scram_verifier_to_key_on(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute(
                'userPassword',
                '{SCRAM-SHA-256}SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ=='
                . '$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=',
            ),
        );

        self::assertNull($this->subject($entry)->getSaslIdentity(
            'alice',
            MechanismName::CRAM_MD5,
        ));
    }

    /**
     * PLAIN verifies the presented password against the stored value, so a hash is still usable there.
     */
    public function test_get_sasl_identity_returns_a_hashed_password_for_plain(): void
    {
        $hashed = '{SHA}' . base64_encode(sha1('secret', true));
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', $hashed),
        );

        $identity = $this->subject($entry)->getSaslIdentity('alice', MechanismName::PLAIN);

        self::assertInstanceOf(SaslIdentity::class, $identity);
        self::assertSame(
            [$hashed],
            $identity->passwords,
        );
    }

    /**
     * Mechanisms keying on the stored value would otherwise take an empty shared secret anyone can reproduce.
     */
    public function test_get_sasl_identity_returns_null_for_an_empty_stored_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', ''),
        );

        self::assertNull(
            $this->subject($entry)->getSaslIdentity('alice', MechanismName::CRAM_MD5),
        );
    }

    public function test_get_sasl_identity_skips_an_empty_stored_password_for_a_usable_one(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', '', 'secret'),
        );

        $identity = $this->subject($entry)->getSaslIdentity('alice', MechanismName::CRAM_MD5);

        self::assertInstanceOf(SaslIdentity::class, $identity);
        self::assertSame(
            ['secret'],
            $identity->passwords,
        );
    }

    public function test_get_sasl_identity_keeps_a_whitespace_only_stored_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', ' '),
        );

        $identity = $this->subject($entry)->getSaslIdentity('alice', MechanismName::CRAM_MD5);

        self::assertInstanceOf(SaslIdentity::class, $identity);
        self::assertSame(
            [' '],
            $identity->passwords,
        );
    }

    public function test_throws_for_an_empty_stored_password(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', ''),
        );

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject($entry)->authenticate('cn=Alice,dc=example,dc=com', '');
    }

    public function test_an_empty_stored_password_does_not_prevent_a_later_value_from_matching(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', '', 'secret'),
        );

        $token = $this->subject($entry)->authenticate('cn=Alice,dc=example,dc=com', 'secret');

        self::assertInstanceOf(BindToken::class, $token);
    }

    public function test_get_sasl_identity_uses_the_same_resolver_as_authenticate(): void
    {
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', 'secret'),
        );

        $this->mockResolver
            ->expects(self::once())
            ->method('resolve')
            ->willReturn($entry);

        $passwordStorage = $this->fromContainer(
            PasswordStorageService::class,
            options: TestServerOptions::cheaplyHashed(),
        );
        $identity = (new PasswordAuthenticator(
            $this->mockResolver,
            $this->mockBackend,
            $passwordStorage,
            new FixedPasswordStorageSelector($passwordStorage),
        ))->getSaslIdentity('alice', MechanismName::SCRAM_SHA256);

        self::assertInstanceOf(SaslIdentity::class, $identity);
    }

    public function test_a_name_resolving_to_nothing_is_refused_at_the_cost_of_a_comparison(): void
    {
        $passwordStorage = $this->measurablePasswordStorage();
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', $passwordStorage->encode('secret')),
        );

        $compared = self::timeRefusedBind($this->authenticatorFor($entry, $passwordStorage));
        $unresolved = self::timeRefusedBind($this->authenticatorFor(null, $passwordStorage));

        self::assertGreaterThan(
            $compared * self::MIN_COMPARISON_COST_RATIO,
            $unresolved,
        );
    }

    public function test_a_stand_in_comparison_runs_under_the_storage_the_policy_selects(): void
    {
        $policy = new PasswordPolicy();
        $selected = $this->createMock(PasswordStorageService::class);
        $selected->expects(self::once())
            ->method('verifyDummy')
            ->with('wrong');
        $selector = $this->createMock(PasswordStorageSelector::class);
        $selector->expects(self::once())
            ->method('serviceForPolicy')
            ->with(self::identicalTo($policy))
            ->willReturn($selected);

        (new PasswordAuthenticator(
            $this->mockResolver,
            $this->mockBackend,
            $this->createMock(PasswordStorageService::class),
            $selector,
        ))->verifyDummy(
            'wrong',
            $policy,
        );
    }

    public function test_an_entry_without_a_password_is_refused_at_the_cost_of_a_comparison(): void
    {
        $passwordStorage = $this->measurablePasswordStorage();
        $entry = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('userPassword', $passwordStorage->encode('secret')),
        );
        $passwordless = new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn', 'Bob'),
        );

        $compared = self::timeRefusedBind($this->authenticatorFor($entry, $passwordStorage));
        $uncompared = self::timeRefusedBind($this->authenticatorFor($passwordless, $passwordStorage));

        self::assertGreaterThan(
            $compared * self::MIN_COMPARISON_COST_RATIO,
            $uncompared,
        );
    }

    public function test_a_password_over_the_length_limit_is_refused_at_the_cost_of_a_comparison(): void
    {
        $passwordStorage = $this->measurablePasswordStorage();
        $authenticator = $this->authenticatorFor(
            new Entry(
                new Dn('cn=Alice,dc=example,dc=com'),
                new Attribute(
                    'userPassword',
                    $passwordStorage->encode('secret'),
                ),
            ),
            $passwordStorage,
        );

        $compared = self::timeRefusedBind($authenticator);
        $overLength = self::timeRefusedBind(
            $authenticator,
            str_repeat(
                'a',
                513,
            ),
        );

        self::assertGreaterThan(
            $compared * self::MIN_COMPARISON_COST_RATIO,
            $overLength,
        );
    }

    /**
     * Fastest of several attempts at refusing a bind that cannot succeed, in seconds.
     */
    private static function timeRefusedBind(
        PasswordAuthenticator $authenticator,
        string $password = 'wrong',
    ): float {
        $fastest = null;

        for ($sample = 0; $sample < self::TIMING_SAMPLES; $sample++) {
            $start = microtime(true);

            try {
                $authenticator->authenticate(
                    'cn=Alice,dc=example,dc=com',
                    $password,
                );
            } catch (OperationException) {
            }

            $elapsed = microtime(true) - $start;
            $fastest = $fastest === null
                ? $elapsed
                : min($fastest, $elapsed);
        }

        return (float) $fastest;
    }

    /**
     * A bcrypt service at a cost each verify measures well above scheduling noise.
     */
    private function measurablePasswordStorage(): PasswordStorageService
    {
        $options = TestServerOptions::cheaplyHashed();
        $options->getPasswordConfig()->setStorage(PasswordStorage::bcrypt(self::CHEAP_BCRYPT_COST));

        return $this->fromContainer(
            PasswordStorageService::class,
            options: $options,
        );
    }

    private static function storedAlice(): Entry
    {
        return Entry::fromArray(
            'cn=Alice,dc=example,dc=com',
            [
                'userPassword' => 'secret',
                'entryUUID' => self::ALICE_UUID,
            ],
        );
    }

    private function authenticatorFor(
        ?Entry $resolvedEntry,
        PasswordStorageService $passwordStorage,
    ): PasswordAuthenticator {
        $resolver = $this->createMock(BindNameResolverInterface::class);
        $resolver->method('resolve')
            ->willReturn($resolvedEntry);

        return new PasswordAuthenticator(
            $resolver,
            $this->mockBackend,
            $passwordStorage,
            new FixedPasswordStorageSelector($passwordStorage),
        );
    }

    private function ambiguousAuthenticator(PasswordStorageService $passwordStorage): PasswordAuthenticator
    {
        $resolver = $this->createMock(BindNameResolverInterface::class);
        $resolver->method('resolve')
            ->willThrowException(new AmbiguousBindNameException('uid'));

        return new PasswordAuthenticator(
            $resolver,
            $this->mockBackend,
            $passwordStorage,
            new FixedPasswordStorageSelector($passwordStorage),
        );
    }

    private function subject(?Entry $resolvedEntry = null): PasswordAuthenticator
    {
        $this->mockResolver
            ->method('resolve')
            ->with(
                self::isType('string'),
                $this->mockBackend,
            )
            ->willReturn($resolvedEntry);
        $passwordStorage = $this->fromContainer(
            PasswordStorageService::class,
            options: TestServerOptions::cheaplyHashed(),
        );

        return new PasswordAuthenticator(
            $this->mockResolver,
            $this->mockBackend,
            $passwordStorage,
            new FixedPasswordStorageSelector($passwordStorage),
        );
    }
}
