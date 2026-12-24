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

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\ConfigIdentityAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class ManagerCustomAuthenticatorTest extends TestCase
{
    use ServerContainerTrait;

    private const MANAGER_PASSWORD = '12345';

    private const MANAGER_HASH = '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private PasswordAuthenticatableInterface&MockObject $custom;

    private ConfigIdentityAuthenticator $subject;

    protected function setUp(): void
    {
        $this->custom = $this->createMock(PasswordAuthenticatableInterface::class);
        $graph = $this->containerFor(
            EntryFixture::inMemoryStorage(),
            TestServerOptions::defaults()
                ->setManagerPassword(self::MANAGER_HASH)
                ->setPasswordAuthenticator($this->custom),
        );
        $graph->get(ConfigContextInitializer::class)->initialize();
        $graph->get(SeededEntryInitializer::class)->initialize();

        $this->subject = $graph
            ->forConnection(
                $this->createStub(Socket::class),
                new ConnectionContext(),
            )
            ->get(ConfigIdentityAuthenticator::class);
    }

    public function test_the_manager_binds_against_its_stored_entry_without_reaching_the_custom_authenticator(): void
    {
        $this->custom
            ->expects(self::never())
            ->method('authenticate');

        self::assertInstanceOf(
            ManagerToken::class,
            $this->subject->authenticate(
                ConfigDn::Manager->value,
                self::MANAGER_PASSWORD,
            ),
        );
    }

    public function test_a_custom_authenticator_answering_with_the_manager_is_refused(): void
    {
        $this->custom
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(ConfigDn::Manager->value));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->authenticate(
            'an-impostor',
            'anything',
        );
    }

    public function test_the_custom_authenticator_still_authenticates_every_other_name(): void
    {
        $token = BindToken::fromDn(self::USER_DN);
        $this->custom
            ->method('authenticate')
            ->willReturn($token);

        self::assertSame(
            $token,
            $this->subject->authenticate(
                'user',
                'secret',
            ),
        );
    }
}
