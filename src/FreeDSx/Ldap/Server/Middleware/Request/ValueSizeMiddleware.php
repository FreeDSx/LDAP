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

namespace FreeDSx\Ldap\Server\Middleware\Request;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\AssertionValues;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;

use function array_map;
use function strlen;

/**
 * Refuses a request asserting or writing a value larger than its type may store, before any step prepares the value.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ValueSizeMiddleware implements MiddlewareInterface
{
    public function __construct(private ValueSizeLimits $limits) {}

    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $this->assertAssertedValuesFit($context->message);
        $this->assertWrittenValuesFit($context->message->getRequest());

        return $next->handle($context);
    }

    /**
     * @throws OperationException
     */
    private function assertAssertedValuesFit(LdapMessageRequest $message): void
    {
        foreach (AssertionValues::describedOf($message) as $description => $value) {
            $limit = $this->limits->of($description);

            if ($limit !== AttributeType::EXTENSION_UNLIMITED_VALUES && strlen($value) > $limit) {
                self::refuse();
            }
        }
    }

    /**
     * @throws OperationException
     */
    private function assertWrittenValuesFit(RequestInterface $request): void
    {
        foreach (self::writtenAttributesOf($request) as $attribute) {
            $limit = $this->limits->of($attribute->getDescription());

            if ($limit === AttributeType::EXTENSION_UNLIMITED_VALUES) {
                continue;
            }
            foreach ($attribute->getValues() as $value) {
                if (strlen($value) > $limit) {
                    self::refuse();
                }
            }
        }
    }

    /**
     * Each attribute an add or a change supplies, a change's delete values included.
     *
     * @return Attribute[]
     */
    private static function writtenAttributesOf(RequestInterface $request): array
    {
        return match (true) {
            $request instanceof AddRequest => $request->getEntry()->getAttributes(),
            $request instanceof ModifyRequest => array_map(
                static fn(Change $change): Attribute => $change->getAttribute(),
                $request->getChanges(),
            ),
            default => [],
        };
    }

    /**
     * @throws OperationException
     */
    private static function refuse(): never
    {
        throw new OperationException(
            'A value is larger than the server allows.',
            ResultCode::ADMIN_LIMIT_EXCEEDED,
        );
    }
}
