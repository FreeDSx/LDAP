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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Response\PasswordModifyResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Decoder\Request\PasswordModifyRequestDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Extended\ServerPasswordModifyHandler;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\FixedPasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\Backend\Write\WriteHandlerInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use FreeDSx\Ldap\Server\Operation\PasswordModifyOperationResult;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordGenerator;
use FreeDSx\Ldap\Server\PasswordModify\NewPassword\PasswordReplacement;
use FreeDSx\Ldap\Server\PasswordModify\PasswordChangeWriter;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyRequestReader;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyService;
use FreeDSx\Ldap\Server\PasswordModify\Target\NodeRotationAuthorizer;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetAuthorizer;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetLookup;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

/**
 * Covers the transport seam: decoding, response building, and error mapping. The use case itself is exercised by
 * {@see \Tests\Unit\FreeDSx\Ldap\Server\PasswordModify\PasswordModifyServiceTest}.
 */
final class ServerPasswordModifyHandlerTest extends TestCase
{
    use ServerContainerTrait;

    private const ELEMENT_BUDGET = 10;

    private ReadBackendInterface&MockObject $mockBackend;

    private WriteHandlerInterface&MockObject $mockWriteHandler;

    private ServerPasswordModifyHandler $subject;

    private Entry $userEntry;

    private BindToken $userToken;

    protected function setUp(): void
    {
        $this->mockBackend = $this->createMock(ReadBackendInterface::class);
        $this->mockWriteHandler = $this->createMock(WriteHandlerInterface::class);

        $this->userEntry = new Entry(
            new Dn('cn=user,dc=foo,dc=bar'),
            new Attribute('userPassword', '12345'),
        );
        $this->userToken = BindToken::fromDn(
            'cn=user,dc=foo,dc=bar',
        );

        $passwordStorage = $this->fromContainer(
            PasswordStorageService::class,
            options: TestServerOptions::cheaplyHashed(),
        );
        $changeGuard = $this->fromConnectionScope(PasswordPolicyChangeGuard::class);
        $this->subject = new ServerPasswordModifyHandler(
            service: new PasswordModifyService(
                new TargetAuthorizer(
                    new TargetLookup(
                        $this->mockBackend,
                        $this->createMock(BindNameResolverInterface::class),
                    ),
                    $this->createMock(AccessControlInterface::class),
                    new ReservedContextWriteGuard(
                        NamingContextRegistry::forServer(),
                        new SeededEntries(),
                    ),
                    $changeGuard,
                    $this->fromContainer(AttributeTypeSpelling::class),
                ),
                new NodeRotationAuthorizer(
                    $this->createMock(ReadEntryInterface::class),
                    NodeFixture::confidentiality(),
                    $passwordStorage,
                ),
                new PasswordReplacement(
                    new FixedPasswordStorageSelector($passwordStorage),
                    new PasswordGenerator(
                        new PasswordPolicyResolver(
                            $this->mockBackend,
                            new DefaultPolicySource($this->mockBackend),
                        ),
                        512,
                    ),
                    $changeGuard,
                    NodeFixture::confidentiality(),
                ),
                new PasswordChangeWriter(
                    $this->mockWriteHandler,
                    new AccountChangeReporter(new EventLogger(null)),
                    $changeGuard,
                ),
            ),
            requestReader: new PasswordModifyRequestReader(
                $this->fromContainer(PasswordModifyRequestDecoder::class),
                self::ELEMENT_BUDGET,
            ),
        );
    }

    public function test_self_service_change_sends_success_response(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn($this->userEntry);

        $stream = $this->subject->handleRequest(
            new LdapMessageRequest(
                1,
                new PasswordModifyRequest(null, '12345', 'newpass'),
            ),
            $this->userToken,
        );

        $response = $this->singleResponse($stream->messages);
        self::assertInstanceOf(PasswordModifyResponse::class, $response);
        self::assertNull($response->getGeneratedPassword());

        $outcome = $stream->outcome();
        self::assertInstanceOf(PasswordModifyOperationResult::class, $outcome);
        self::assertSame(
            OperationOutcome::Succeeded,
            $outcome->outcome(),
        );
    }

    public function test_server_generated_password_is_returned_in_response(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn($this->userEntry);

        $stream = $this->subject->handleRequest(
            new LdapMessageRequest(
                1,
                new PasswordModifyRequest(null, '12345', null),
            ),
            $this->userToken,
        );

        $response = $this->singleResponse($stream->messages);
        self::assertInstanceOf(PasswordModifyResponse::class, $response);
        self::assertSame(
            16,
            strlen((string) $response->getGeneratedPassword()),
        );
    }

    public function test_anonymous_token_is_rejected_with_unwilling_to_perform(): void
    {
        $stream = $this->subject->handleRequest(
            new LdapMessageRequest(1, new PasswordModifyRequest()),
            new AnonToken(),
        );

        self::assertSame(
            ResultCode::UNWILLING_TO_PERFORM,
            $this->singleResponse($stream->messages)->getResultCode(),
        );
    }

    public function test_a_request_naming_no_field_is_rejected_with_protocol_error(): void
    {
        $stream = $this->subject->handleRequest(
            new LdapMessageRequest(1, new PasswordModifyRequest()),
            $this->userToken,
        );

        self::assertSame(
            ResultCode::PROTOCOL_ERROR,
            $this->singleResponse($stream->messages)->getResultCode(),
        );
    }

    #[DataProvider('undecodableValueProvider')]
    public function test_a_value_it_cannot_decode_is_refused_with_protocol_error_and_changes_nothing(string $value): void
    {
        $this->mockWriteHandler
            ->expects(self::never())
            ->method('handle');

        $stream = $this->subject->handleRequest(
            new LdapMessageRequest(
                1,
                new ExtendedRequest(
                    ExtendedRequest::OID_PWD_MODIFY,
                    $value,
                ),
            ),
            $this->userToken,
        );

        self::assertSame(
            ResultCode::PROTOCOL_ERROR,
            $this->singleResponse($stream->messages)->getResultCode(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function undecodableValueProvider(): iterable
    {
        $encoder = new LdapEncoder();

        yield 'a field it does not recognize' => [
            $encoder->encode(Asn1::sequence(
                Asn1::context(
                    2,
                    Asn1::octetString('newpass'),
                ),
                Asn1::context(
                    3,
                    Asn1::octetString('extension'),
                ),
            )),
        ];
        yield 'a value that is not a sequence' => [
            $encoder->encode(Asn1::octetString('')),
        ];
        yield 'a field that is not context tagged' => [
            $encoder->encode(Asn1::sequence(Asn1::octetString('newpass'))),
        ];
        yield 'a value that is not BER' => [
            "\x01\x02\x03",
        ];
        yield 'an empty value' => [
            '',
        ];
    }

    public function test_a_value_past_the_element_budget_is_answered_with_admin_limit_exceeded(): void
    {
        $this->mockWriteHandler
            ->expects(self::never())
            ->method('handle');

        $stream = $this->subject->handleRequest(
            new LdapMessageRequest(
                1,
                new ExtendedRequest(
                    ExtendedRequest::OID_PWD_MODIFY,
                    (new LdapEncoder())->encode(Asn1::sequence(...array_fill(
                        0,
                        self::ELEMENT_BUDGET + 1,
                        Asn1::context(
                            2,
                            Asn1::octetString('newpass'),
                        ),
                    ))),
                ),
            ),
            $this->userToken,
        );

        self::assertSame(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            $this->singleResponse($stream->messages)->getResultCode(),
        );
    }

    #[DataProvider('singleFieldProvider')]
    public function test_a_request_naming_one_field_is_accepted(PasswordModifyRequest $request): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn($this->userEntry);

        $stream = $this->subject->handleRequest(
            new LdapMessageRequest(1, $request),
            $this->userToken,
        );

        self::assertNotSame(
            ResultCode::PROTOCOL_ERROR,
            $this->singleResponse($stream->messages)->getResultCode(),
        );
    }

    /**
     * @return iterable<string, array{PasswordModifyRequest}>
     */
    public static function singleFieldProvider(): iterable
    {
        // Naming only the user is how an administrator asks the server to pick the new password.
        yield 'userIdentity only' => [
            new PasswordModifyRequest('cn=user,dc=foo,dc=bar'),
        ];
        yield 'newPasswd only' => [
            new PasswordModifyRequest(null, null, 'newpass'),
        ];
        yield 'oldPasswd only' => [
            new PasswordModifyRequest(null, '12345'),
        ];
    }

    public function test_an_operation_error_is_sent_as_a_standard_response(): void
    {
        $this->mockBackend
            ->method('get')
            ->willReturn($this->userEntry);

        $stream = $this->subject->handleRequest(
            new LdapMessageRequest(
                1,
                new PasswordModifyRequest(null, 'wrongpass', 'newpass'),
            ),
            $this->userToken,
        );

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->singleResponse($stream->messages)->getResultCode(),
        );

        $outcome = $stream->outcome();
        self::assertInstanceOf(PasswordModifyOperationResult::class, $outcome);
        self::assertSame(
            OperationOutcome::Failed,
            $outcome->outcome(),
        );
    }

    /**
     * @param iterable<LdapMessageResponse> $messages
     */
    private function singleResponse(iterable $messages): LdapResult
    {
        $messages = [...$messages];
        self::assertCount(
            1,
            $messages,
        );
        $response = $messages[0]->getResponse();
        self::assertInstanceOf(
            LdapResult::class,
            $response,
        );

        return $response;
    }
}
