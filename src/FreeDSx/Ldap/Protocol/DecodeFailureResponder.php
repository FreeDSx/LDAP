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
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\RequestRefusedException;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Token\AnonToken;

/**
 * Answers a message whose envelope parsed but whose body did not.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class DecodeFailureResponder
{
    public function __construct(
        private ServerQueue $queue,
        private SessionIdentity $identity,
        private EventLogger $eventLogger = new EventLogger(null),
        private ResponseFactory $responseFactory = new ResponseFactory(),
    ) {}

    /**
     * @throws EncoderException
     */
    public function answer(MessageDecodeException $e): DecodeFailureOutcome
    {
        // A response on the reserved message ID 0 would read as an unsolicited notification.
        if ($e->getMessageId() === 0) {
            return DecodeFailureOutcome::Unanswerable;
        }

        $response = $this->responseFactory->getDecodeFailureResponse(
            $e->getMessageId(),
            $e->getProtocolOpTag(),
            $e->getMessage(),
            $e->getResultCode(),
        );

        // An operation with no response, or a response tag masquerading as a request, leaves nothing to answer with.
        if ($response === null) {
            return $this->dropRefused($e);
        }

        // RFC 4513 §4 moves a session to anonymous on receipt of a bind, and one that fails leaves it there.
        if ($response->getResponse() instanceof BindResponse) {
            $this->identity->setToken(new AnonToken());
        }

        $this->record($e);
        $this->queue->sendMessage($response);

        return DecodeFailureOutcome::Answered;
    }

    /**
     * A request refused for room that takes no response is recorded and dropped instead of ending the session.
     */
    private function dropRefused(MessageDecodeException $e): DecodeFailureOutcome
    {
        if (!$e instanceof RequestRefusedException) {
            return DecodeFailureOutcome::Unanswerable;
        }
        $this->record($e);

        return DecodeFailureOutcome::Dropped;
    }

    private function record(MessageDecodeException $e): void
    {
        if ($e instanceof RequestRefusedException) {
            $this->eventLogger->record(
                ServerEvent::OperationRefused,
                [
                    EventContext::MESSAGE_ID => $e->getMessageId(),
                    EventContext::RESULT_CODE => $e->getResultCode(),
                    EventContext::REASON => $e->getMessage(),
                ],
            );

            return;
        }

        $this->eventLogger->record(
            ServerEvent::MessageDecodeFailed,
            [
                EventContext::REASON_MESSAGE => $e->getMessage(),
                EventContext::REASON_CODE => $e->getResultCode(),
            ],
        );
    }
}
