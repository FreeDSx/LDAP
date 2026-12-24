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

namespace FreeDSx\Ldap\Server\Middleware\Outcome;

use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\OperationOutcome;
use Throwable;

/**
 * Reloads the server once a change to the settings the directory stores has been answered and committed.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigChangeReloadMiddleware implements MiddlewareInterface
{
    public function __construct(
        private ConfigSections $sections,
        private ReloadRequesterInterface $reloads,
    ) {}

    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $request = $context->message->getRequest();

        try {
            $stream = $next->handle($context);
        } catch (SessionEndedException $e) {
            // The session ends before its change is attempted, which leaves nothing stored to reload.
            throw $e;
        } catch (Throwable $e) {
            // A change committed before its answer failed to write is stored all the same; an extra reload is harmless.
            if ($this->isSettingChange($request)) {
                $this->reloads->request();
            }

            throw $e;
        }

        if ($stream->outcome()->outcome() === OperationOutcome::Succeeded && $this->isSettingChange($request)) {
            $this->reloads->request();
        }

        return $stream;
    }

    private function isSettingChange(RequestInterface $request): bool
    {
        return $request instanceof ModifyRequest
            && $this->sections->isSectionEntry($request->getDn());
    }
}
