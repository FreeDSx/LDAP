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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\InvalidDnSyntaxException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Server\AccessControl\OperationTargetDn;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;

use function strlen;

/**
 * Refuses requests naming an oversized, malformed, or non-UTF-8 target DN (RFC 4511 4.1.2, A.2).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class TargetDnSyntaxMiddleware implements MiddlewareInterface
{
    /**
     * @throws OperationException
     */
    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $request = $context->message->getRequest();

        foreach (OperationTargetDn::named($request) as $dn) {
            self::assertUsable($dn);
        }

        if ($request instanceof ModifyDnRequest) {
            self::assertModifyDnResult($request);
        }

        return $next->handle($context);
    }

    /**
     * @throws OperationException
     */
    private static function assertModifyDnResult(ModifyDnRequest $request): void
    {
        $newRdn = $request->getNewRdn();

        if (strlen($newRdn->toString()) > Dn::MAX_LENGTH) {
            self::refuseLength();
        }

        if ($newRdn->hasUnescapedComma()) {
            self::refuse('The new RDN contains an unescaped comma.');
        }

        try {
            Rdn::create($newRdn->toString());
        } catch (InvalidDnSyntaxException $e) {
            self::refuse($e->getMessage());
        }

        $result = OperationTargetDn::resultOf($request);

        if (strlen($result->toString()) > Dn::MAX_LENGTH) {
            self::refuseLength();
        }

        if (!Dn::isValid($result)) {
            self::refuse('The request names a DN that is not valid.');
        }

        if (!$result->isUtf8()) {
            self::refuse('The new RDN is not encoded as UTF-8.');
        }

        if (strlen($result->normalizedString()) > Dn::MAX_LENGTH) {
            self::refuseLength();
        }
    }

    /**
     * @throws OperationException
     */
    private static function assertUsable(Dn $dn): void
    {
        if (strlen($dn->toString()) > Dn::MAX_LENGTH) {
            self::refuseLength();
        }

        // An unparsed DN would otherwise fall back to a lowercased string and read as a missing entry.
        if (!Dn::isValid($dn)) {
            self::refuse('The request names a DN that is not valid.');
        }

        // Parsing alone accepts octets that are not UTF-8, whether sent raw or as hexpairs.
        if (!$dn->isUtf8()) {
            self::refuse('The request names a DN that is not encoded as UTF-8.');
        }

        if (strlen($dn->normalizedString()) > Dn::MAX_LENGTH) {
            self::refuseLength();
        }
    }

    /**
     * @throws OperationException
     */
    private static function refuse(string $message): never
    {
        throw new OperationException(
            $message,
            ResultCode::INVALID_DN_SYNTAX,
        );
    }

    /**
     * @throws OperationException
     */
    private static function refuseLength(): never
    {
        throw new OperationException(
            'The request names a DN that exceeds the maximum supported length.',
            ResultCode::ADMIN_LIMIT_EXCEEDED,
        );
    }
}
