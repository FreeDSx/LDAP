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

namespace FreeDSx\Ldap\Protocol\Factory;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;

use function sprintf;

/**
 * Per-route handler factories keyed by HandlerId value, each built from a HandlerContext and the request.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ProtocolHandlerFactoryMap
{
    /**
     * @param array<string, callable(HandlerContext, ServerRequestContext): ServerProtocolHandlerInterface> $factories
     */
    public function __construct(private array $factories) {}

    /**
     * @throws RuntimeException when the route has no registered factory.
     */
    public function make(
        HandlerId $handlerId,
        HandlerContext $context,
        ServerRequestContext $request,
    ): ServerProtocolHandlerInterface {
        $factory = $this->factories[$handlerId->value]
            ?? throw new RuntimeException(sprintf(
                'No handler factory is registered for the "%s" route.',
                $handlerId->value,
            ));

        return $factory(
            $context,
            $request,
        );
    }
}
