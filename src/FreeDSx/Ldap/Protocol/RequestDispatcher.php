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

namespace FreeDSx\Ldap\Protocol;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\ResponseAlreadySentException;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\FailureAnswerTrait;

/**
 * Runs a single request through the pipeline, answering recoverable failures while keeping the session open.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class RequestDispatcher
{
    use FailureAnswerTrait;

    public function __construct(
        private ServerQueue $queue,
        private MiddlewareHandlerInterface $requestPipeline,
        private EventLogger $eventLogger,
        private ConnectionContext $connectionContext,
        private ResponseFactory $responseFactory = new ResponseFactory(),
    ) {}

    /**
     * @throws EncoderException
     */
    public function dispatch(LdapMessageRequest $message): void
    {
        try {
            $this->requestPipeline->handle(new ServerRequestContext(
                $message,
                null,
                $this->connectionContext,
            ));
        } catch (ResponseAlreadySentException) {
            # A handler already sent the response (e.g. SASL, which needs the correct multi-round message ID), so
            # there is nothing further to do for this message.
        } catch (AnswerableExceptionInterface $e) {
            # No middleware sees a failure thrown above the writer; a failed bind keeps the session (RFC 4511 4.2.1).
            $failure = $this->answerFor($e) ?? throw $e;

            $this->eventLogger->recordFailure(
                ServerEvent::OperationRefused,
                $failure,
                message: $message,
                cause: $failure->getPrevious(),
            );
            $this->queue->sendMessage($this->responseFactory->getStandardResponse(
                $message,
                $failure->getCode(),
                $failure->getDiagnostic(),
                null,
                [],
                ...$failure->controls()->toArray(),
            ));
        }
    }
}
