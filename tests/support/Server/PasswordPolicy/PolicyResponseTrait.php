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

namespace Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy;

use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\Response\PasswordPolicyResponseInterceptor;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Runs a request through its handler and keeps the response a client would get.
 */
trait PolicyResponseTrait
{
    private PasswordPolicyContext $context;

    private ?LdapMessageResponse $response = null;

    protected function handle(
        ServerProtocolHandlerInterface $handler,
        LdapMessageRequest $request,
        TokenInterface $token,
    ): void {
        $stream = $handler->handleRequest(
            $request,
            $token,
        );
        $messages = [...$stream->messages];
        self::assertCount(
            1,
            $messages,
        );
        $this->response = (new PasswordPolicyResponseInterceptor($this->context))->intercept($messages[0]);
    }

    protected function handledResponse(): LdapMessageResponse
    {
        self::assertNotNull($this->response);

        return $this->response;
    }
}
