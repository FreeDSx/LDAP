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

namespace FreeDSx\Ldap\Server\PasswordModify;

use FreeDSx\Ldap\Exception\AdminLimitExceededException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Decoder\DecodeContext;
use FreeDSx\Ldap\Protocol\Decoder\Request\PasswordModifyRequestDecoder;

use function is_string;

/**
 * Reads an RFC 3062 request from the extended request carrying it, answering one it cannot decode or that is too large.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordModifyRequestReader
{
    /**
     * @param int|null $elementBudget the elements a request value may hold, or null for no limit.
     */
    public function __construct(
        private PasswordModifyRequestDecoder $decoder,
        private ?int $elementBudget,
    ) {}

    /**
     * @throws OperationException
     */
    public function read(RequestInterface $request): PasswordModifyRequest
    {
        if ($request instanceof PasswordModifyRequest) {
            return $request;
        }

        try {
            return $this->decoder->decode(
                $this->valueOf($request),
                new DecodeContext($this->elementBudget),
            );
        } catch (ProtocolException $e) {
            throw new OperationException(
                $e->getMessage(),
                ResultCode::PROTOCOL_ERROR,
                $e,
            );
        } catch (AdminLimitExceededException $e) {
            throw new OperationException(
                $e->getDiagnostic(),
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e,
            );
        }
    }

    /**
     * The value as the client sent it, which a request decoded from the wire always carries as a string.
     *
     * @throws ProtocolException
     */
    private function valueOf(RequestInterface $request): ?string
    {
        $value = $request instanceof ExtendedRequest
            ? $request->getValue()
            : null;
        if ($value !== null && !is_string($value)) {
            throw new ProtocolException('The password modify request is malformed.');
        }

        return $value;
    }
}
