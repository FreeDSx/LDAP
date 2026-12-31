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

namespace FreeDSx\Ldap\Server\Middleware\Gate;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AddRequest;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\Session\SessionIdentity;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Token\AnonToken;

use function array_map;
use function strcasecmp;

/**
 * Refuses what carries replicated content or a node secret over a connection the provider's switch does not accept.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicationConfidentialityMiddleware implements MiddlewareInterface
{
    public function __construct(
        private ReplicationConfidentiality $confidentiality,
        private NodeElevation $nodes,
        private SessionIdentity $identity,
    ) {}

    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        if ($this->confidentiality->isSatisfied() || !$this->needsConfidentiality($context->message)) {
            return $next->handle($context);
        }
        $this->forgetIdentityOnBind($context->message->getRequest());

        throw new OperationException(
            'This operation requires a confidential connection.',
            ResultCode::CONFIDENTIALITY_REQUIRED,
        );
    }

    /**
     * A refused bind still discards any prior authentication, as RFC 4511 section 4.2.1 has every bind do.
     */
    private function forgetIdentityOnBind(RequestInterface $request): void
    {
        if (!$request instanceof BindRequest) {
            return;
        }

        $this->identity->setToken(new AnonToken());
    }

    private function needsConfidentiality(LdapMessageRequest $message): bool
    {
        $request = $message->getRequest();

        return match (true) {
            $request instanceof ExtendedRequest => $request->getName() === ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
            $request instanceof SearchRequest => $message->controls()->has(Control::OID_SYNC_REQUEST),
            $request instanceof SimpleBindRequest => $this->nodes->isNodeName($request->getUsername()),
            $request instanceof AddRequest => $this->nodes->isNode($request->getEntry()->getDn())
                && self::namesPassword(...$request->getEntry()->getAttributes()),
            $request instanceof ModifyRequest => $this->nodes->isNode($request->getDn())
                && self::namesPassword(...array_map(
                    static fn(Change $change): Attribute => $change->getAttribute(),
                    $request->getChanges(),
                )),
            default => false,
        };
    }

    private static function namesPassword(Attribute ...$attributes): bool
    {
        foreach ($attributes as $attribute) {
            $isPassword = strcasecmp(
                $attribute->getName(),
                AttributeTypeOid::NAME_USER_PASSWORD,
            ) === 0;

            if ($isPassword) {
                return true;
            }
        }

        return false;
    }
}
