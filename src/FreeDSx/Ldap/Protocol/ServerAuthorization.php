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

use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\AnonBindRequest;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Abstracts out some of the server authorization logic.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerAuthorization
{
    /**
     * @param array<string> $saslMechanisms The SASL mechanisms a bind may use, none by default.
     */
    public function __construct(
        private readonly AuthSettings $settings,
        private readonly array $saslMechanisms = [],
        private TokenInterface $token = new AnonToken(),
    ) {}

    /**
     * Helps determine if a specific request type actually requires authentication to complete.
     */
    public function isAuthenticationRequired(RequestInterface $request): bool
    {
        if ($this->settings->isRequireAuthentication() === false) {
            return  false;
        }

        if ($request instanceof ExtendedRequest && $request->getName() === ExtendedRequest::OID_WHOAMI) {
            return false;
        } elseif ($request instanceof ExtendedRequest && $request->getName() === ExtendedRequest::OID_START_TLS) {
            return false;
        } elseif ($request instanceof UnbindRequest) {
            return false;
        } elseif ($request instanceof AbandonRequest) {
            return false;
        } elseif ($request instanceof BindRequest) {
            return false;
        } elseif ($this->isRootDseSearch($request)) {
            return false;
        }

        return true;
    }

    /**
     * RFC 4513 5.1.2: a name of non-zero length with an empty password, which the RFC refuses by its own result code.
     */
    public function isUnauthenticatedBind(RequestInterface $request): bool
    {
        return $request instanceof AnonBindRequest
            && $request->getUsername() !== '';
    }

    /**
     * Determine if the bind type is actually supported. Anonymous binding may be disabled.
     */
    public function isAuthenticationTypeSupported(RequestInterface $request): bool
    {
        if ($request instanceof AnonBindRequest) {
            return $this->settings->isAllowAnonymous();
        }

        if ($request instanceof SaslBindRequest) {
            return in_array(
                $request->getMechanism(),
                $this->saslMechanisms,
                true,
            );
        }

        return $request instanceof SimpleBindRequest;
    }

    /**
     * Determine if the incoming request is an authentication attempt.
     */
    public function isAuthenticationRequest(RequestInterface $request): bool
    {
        return $request instanceof BindRequest;
    }

    /**
     * Determine if the current token is "authenticated". In the case where authentication is not required, we always
     * return true.
     */
    public function isAuthenticated(): bool
    {
        if ($this->settings->isRequireAuthentication() === false) {
            return true;
        }

        return $this->token instanceof AuthenticatedTokenInterface;
    }

    /**
     * Set the current token.
     */
    public function setToken(TokenInterface $token): void
    {
        $this->token = $token;
    }

    /**
     * Get the current token.
     */
    public function getToken(): TokenInterface
    {
        return $this->token;
    }

    private function isRootDseSearch(RequestInterface $request): bool
    {
        if (!$request instanceof SearchRequest) {
            return false;
        }

        return $request->getScope() === SearchRequest::SCOPE_BASE_OBJECT
            && $request->getBaseDn()?->isRootDse();
    }
}
