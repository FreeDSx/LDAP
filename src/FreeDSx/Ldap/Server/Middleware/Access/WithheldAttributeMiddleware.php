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

namespace FreeDSx\Ldap\Server\Middleware\Access;

use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldFilterRewriter;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldValueModifyGuard;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;

/**
 * Withholds attributes from search assertions and value-level modifies, before storage.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class WithheldAttributeMiddleware implements MiddlewareInterface
{
    public function __construct(
        private WithheldFilterRewriter $rewriter,
        private WithheldValueModifyGuard $valueModify,
    ) {}

    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $request = $context->message->getRequest();

        if ($request instanceof SearchRequest) {
            $request->setFilter($this->rewriter->rewrite(
                $request->getFilter(),
                $context->tokenOrFail(),
            ));
        }
        if ($request instanceof ModifyRequest) {
            $this->valueModify->assertAllowed(
                $request,
                $context->tokenOrFail(),
            );
        }

        return $next->handle($context);
    }
}
