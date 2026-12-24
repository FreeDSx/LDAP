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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler\Write;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AssertionEvaluator;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Link\BacklinkReader;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolations;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Backend\Write\WriteControlEvaluator;
use FreeDSx\Ldap\Server\Backend\Write\Routing\WriteRequestRouter;
use FreeDSx\Ldap\Server\Operation\WriteOperationResult;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Handles the write requests that are dispatched to the backend.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerDispatchHandler implements ServerProtocolHandlerInterface
{
    public function __construct(
        private WriteRequestRouter $router,
        private AssertionEvaluator $assertions,
        private DerivedResolver $derived,
        private BacklinkReader $backlinks,
        private ReadEntryControlHandler $readEntryControlHandler,
        private ResponseFactory $responseFactory = new ResponseFactory(),
    ) {}

    /**
     * {@inheritDoc}
     *
     * @throws EncoderException
     * @throws OperationException
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $controls = $message->controls();
        $responseControls = new ControlBag();
        $schemaViolations = new SchemaViolations();
        $controlEvaluator = new WriteControlEvaluator(
            $this->assertions,
            $token,
            $controls,
            $this->derived,
            $this->backlinks,
        );

        $this->router->route(
            $message->getRequest(),
            new WriteContext(
                $token,
                $controls,
                schemaViolations: $schemaViolations,
                controlEvaluator: $controlEvaluator,
                responseControls: $responseControls,
            ),
        );

        $preRead = $this->readEntryControlHandler->preRead(
            $controlEvaluator->preReadEntry(),
            $controls,
            $token,
        );
        $postRead = $this->readEntryControlHandler->postRead(
            $controlEvaluator->postReadEntry(),
            $controls,
            $token,
        );

        return ResponseStream::of(
            [$this->responseFactory->getStandardResponse(
                $message,
                ResultCode::SUCCESS,
                '',
                null,
                [],
                ...$this->successControls(
                    $preRead,
                    $postRead,
                ),
                ...$responseControls->toArray(),
            )],
            WriteOperationResult::success(
                $message,
                $schemaViolations,
            ),
        );
    }

    /**
     * @return Control[]
     */
    private function successControls(
        ?Control $preRead,
        ?Control $postRead,
    ): array {
        return array_values(array_filter([
            $preRead,
            $postRead,
        ]));
    }
}
