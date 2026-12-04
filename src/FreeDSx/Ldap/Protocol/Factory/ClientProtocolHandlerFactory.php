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

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Operation;
use FreeDSx\Ldap\Operation\Request;
use FreeDSx\Ldap\Operation\Response;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\ClientProtocolHandler;
use FreeDSx\Ldap\Protocol\ClientProtocolHandler\RequestHandlerInterface;
use FreeDSx\Ldap\Protocol\ClientProtocolHandler\ResponseHandlerInterface;
use FreeDSx\Ldap\Protocol\Decoder\Response\TypedExtendedResponseDecoder;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Ldap\Protocol\Queue\ClientQueueInstantiator;
use FreeDSx\Ldap\Protocol\RootDseLoader;

/**
 * Retrieves the correct handler for a specific client protocol request / response.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ClientProtocolHandlerFactory
{
    /**
     * The responses each request type solicits (RFC 4511 4.2 to 4.12), with intermediate responses only on a search, the one request that processes them.
     */
    private const SOLICITED_RESPONSES = [
        Request\BindRequest::class => [Response\BindResponse::class],
        Request\SearchRequest::class => [
            Response\SearchResultEntry::class,
            Response\SearchResultReference::class,
            Response\SearchResultDone::class,
            Response\IntermediateResponse::class,
        ],
        Request\ModifyRequest::class => [Response\ModifyResponse::class],
        Request\AddRequest::class => [Response\AddResponse::class],
        Request\DeleteRequest::class => [Response\DeleteResponse::class],
        Request\ModifyDnRequest::class => [Response\ModifyDnResponse::class],
        Request\CompareRequest::class => [Response\CompareResponse::class],
        Request\ExtendedRequest::class => [Response\ExtendedResponse::class],
    ];

    public function __construct(
        private ClientOptions $clientOptions,
        private ClientQueueInstantiator $queueInstantiator,
        private RootDseLoader $rootDseLoader,
        private TypedExtendedResponseDecoder $extendedResponses,
    ) {}

    public function forRequest(Request\RequestInterface $request): RequestHandlerInterface
    {
        if ($request instanceof Request\SyncRequest) {
            return new ClientProtocolHandler\ClientSyncHandler(
                queue: $this->queue(),
                options: $this->clientOptions,
            );
        } elseif ($request instanceof Request\SearchRequest) {
            return new ClientProtocolHandler\ClientSearchHandler(
                queue: $this->queue(),
                options: $this->clientOptions,
            );
        } elseif ($request instanceof Request\UnbindRequest) {
            return new ClientProtocolHandler\ClientUnbindHandler($this->queue());
        } elseif ($request instanceof Request\AbandonRequest) {
            return new ClientProtocolHandler\ClientAbandonHandler($this->queue());
        } elseif ($request instanceof Request\SaslBindRequest) {
            return new ClientProtocolHandler\ClientSaslBindHandler(
                $this->queue(),
                $this->rootDseLoader,
            );
        } else {
            return new ClientProtocolHandler\ClientBasicHandler($this->queue());
        }
    }

    /**
     * @throws ProtocolException when the response is not one the request solicits.
     */
    public function forResponse(
        Request\RequestInterface $request,
        Response\ResponseInterface $response,
    ): ResponseHandlerInterface {
        $this->assertSolicited(
            $request,
            $response,
        );

        if ($this->isSearchMessage($request, $response)) {
            return $request instanceof Request\SyncRequest
                ? new ClientProtocolHandler\ClientSyncHandler(
                    queue: $this->queue(),
                    options: $this->clientOptions,
                )
                : new ClientProtocolHandler\ClientSearchHandler(
                    queue: $this->queue(),
                    options: $this->clientOptions,
                );
        } elseif ($response instanceof Operation\LdapResult && $response->getResultCode() === ResultCode::REFERRAL) {
            return new ClientProtocolHandler\ClientReferralHandler($this->clientOptions);
        } elseif ($request instanceof Request\ExtendedRequest && $request->getName() === Request\ExtendedRequest::OID_START_TLS) {
            return new ClientProtocolHandler\ClientStartTlsHandler($this->queue());
        } elseif ($response instanceof Response\ExtendedResponse) {
            return new ClientProtocolHandler\ClientExtendedOperationHandler(
                $this->queue(),
                $this->extendedResponses,
            );
        } else {
            return new ClientProtocolHandler\ClientBasicHandler($this->queue());
        }
    }

    /**
     * Refuses a response that is not one the request solicits, leaving a request of a type it does not know unchecked.
     *
     * @throws ProtocolException
     */
    private function assertSolicited(
        Request\RequestInterface $request,
        Response\ResponseInterface $response,
    ): void {
        foreach (self::SOLICITED_RESPONSES as $requestType => $responseTypes) {
            if ($request instanceof $requestType && !$this->isAnyOf($response, $responseTypes)) {
                throw new ProtocolException('The server answered with a response that does not match the request.');
            }
        }
    }

    /**
     * @param list<class-string<Response\ResponseInterface>> $types
     */
    private function isAnyOf(
        Response\ResponseInterface $response,
        array $types,
    ): bool {
        foreach ($types as $type) {
            if ($response instanceof $type) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the response is one a search streams, intermediates included, which only a search request solicits.
     */
    private function isSearchMessage(
        Request\RequestInterface $request,
        Response\ResponseInterface $response,
    ): bool {
        if ($response instanceof Response\IntermediateResponse) {
            return $request instanceof Request\SearchRequest;
        }

        return $response instanceof Response\SearchResultDone
            || $response instanceof Response\SearchResultEntry
            || $response instanceof Response\SearchResultReference;
    }

    private function queue(): ClientQueue
    {
        return $this->queueInstantiator->make();
    }
}
