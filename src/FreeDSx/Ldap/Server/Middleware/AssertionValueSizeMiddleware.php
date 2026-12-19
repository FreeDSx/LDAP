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

namespace FreeDSx\Ldap\Server\Middleware;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Queue\Budget\AssertionValues;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;

use function strlen;

/**
 * Refuses a request asserting a value larger than its type may store, before any step prepares the value.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AssertionValueSizeMiddleware implements MiddlewareInterface
{
    public function __construct(private ValueSizeLimits $limits) {}

    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        foreach (AssertionValues::describedOf($context->message) as $description => $value) {
            $limit = $this->limits->of($description);

            if ($limit !== AttributeType::EXTENSION_UNLIMITED_VALUES && strlen($value) > $limit) {
                throw new OperationException(
                    'An asserted value is larger than the server allows.',
                    ResultCode::ADMIN_LIMIT_EXCEEDED,
                );
            }
        }

        return $next->handle($context);
    }
}
