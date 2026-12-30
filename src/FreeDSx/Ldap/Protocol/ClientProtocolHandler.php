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

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\ReferralException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Protocol\Factory\ClientProtocolHandlerFactory;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Protocol\Queue\ClientQueueInstantiator;
use FreeDSx\Socket\Exception\ConnectionException as SocketException;
use FreeDSx\Socket\Exception\IdleTimeoutException;
use FreeDSx\Socket\Exception\WaitCancelledException;

/**
 * Handles client specific protocol communication details.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ClientProtocolHandler
{
    private ?ClientQueue $queue = null;

    private bool $isSending = false;

    public function __construct(
        private readonly ClientOptions $options,
        private readonly ClientQueueInstantiator $clientQueueInstantiator,
        private readonly ClientProtocolHandlerFactory $protocolHandlerFactory,
    ) {}

    /**
     * @throws ConnectionException
     * @throws OperationException
     * @throws UnsolicitedNotificationException
     * @throws BindException
     * @throws ReferralException
     */
    public function send(
        RequestInterface $request,
        Control ...$controls,
    ): ?LdapMessageResponse {
        $isWithinAnother = $this->isSending;
        $this->isSending = true;

        try {
            $messageTo = new LdapMessageRequest(
                $this->queue()->generateId(),
                $request,
                ...$this->options->getControls()->toArray(),
                ...$controls,
            );
            // A request sent from the handler of another must not skip the results the other still waits for.
            if (!$isWithinAnother) {
                $this->queue()->skipAnswersBefore($messageTo->getMessageId());
            }

            return $this->exchange($messageTo);
        } catch (UnsolicitedNotificationException $exception) {
            if ($exception->isNoticeOfDisconnection()) {
                $this->queue()->closeAfterFailure();

                throw new NoticeOfDisconnectException(
                    sprintf(
                        'The remote server has disconnected the session. %s',
                        $exception->getMessage(),
                    ),
                    $exception->getCode(),
                );
            }

            throw $exception;
        } catch (SocketException $exception) {
            // A read timeout or a cancelled task leaves the socket usable, unlike a transport failure.
            if (!$exception instanceof IdleTimeoutException && !$exception instanceof WaitCancelledException) {
                $this->queue?->closeAfterFailure();
            }

            throw new ConnectionException(
                $exception->getMessage(),
                $exception->getCode(),
                $exception,
            );
        } finally {
            $this->isSending = $isWithinAnother;
        }
    }

    /**
     * @throws ConnectionException
     * @throws OperationException
     * @throws ProtocolException
     * @throws BindException
     * @throws ReferralException
     * @throws SocketException
     */
    private function exchange(LdapMessageRequest $messageTo): ?LdapMessageResponse
    {
        $request = $messageTo->getRequest();

        try {
            $messageFrom = $this->protocolHandlerFactory
                ->forRequest($request)
                ->handleRequest($messageTo);
            if ($messageFrom === null) {
                return null;
            }

            return $this->protocolHandlerFactory->forResponse(
                $request,
                $messageFrom->getResponse(),
            )->handleResponse(
                $messageTo,
                $messageFrom,
            );
        } catch (ProtocolException|SocketException $exception) {
            if ($this->mustBeAnsweredBeforeAnother($request)) {
                $this->queue()->closeAfterFailure();
            }

            throw $exception;
        }
    }

    /**
     * RFC 4511 §4.2.1 and §4.14.1: nothing may be sent after a bind or StartTLS until its response is received.
     */
    private function mustBeAnsweredBeforeAnother(RequestInterface $request): bool
    {
        if ($request instanceof BindRequest) {
            return true;
        }

        return $request instanceof ExtendedRequest
            && $request->getName() === ExtendedRequest::OID_START_TLS;
    }

    /**
     * @throws SocketException
     */
    private function queue(): ClientQueue
    {
        if ($this->queue === null) {
            $this->queue = $this->clientQueueInstantiator->make();
        }

        return $this->queue;
    }
}
