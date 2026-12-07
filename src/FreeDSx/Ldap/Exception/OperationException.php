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

namespace FreeDSx\Ldap\Exception;

use Exception;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Operation\ResultCode;
use Throwable;

/**
 * Used in client-side requests to indicate generic issues with non-success request responses for operations. Used to
 * indicate an error during server-side operation processing. The resulting message and code is used in the
 * LDAP result sent back to the client (when thrown from the request handler).
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class OperationException extends Exception implements AnswerableExceptionInterface
{
    /**
     * The diagnostic another server returned, which the client is told as received even when empty.
     */
    private ?string $relayedDiagnostic = null;

    public function __construct(
        string $message = '',
        int $code = ResultCode::OPERATIONS_ERROR,
        ?Throwable $previous = null,
        private readonly ?Dn $matchedDn = null,
        private readonly ControlBag $controls = new ControlBag(),
    ) {
        $message = empty($message)
            ? $this->generateMessage($code)
            : $message;

        parent::__construct(
            $message,
            $code,
            $previous,
        );
    }

    /**
     * A result another server returned, keeping a readable message while its diagnostic is relayed as received.
     */
    public static function relayed(
        string $diagnostic,
        int $code,
        ?Dn $matchedDn = null,
        ControlBag $controls = new ControlBag(),
    ): self {
        $exception = new self(
            $diagnostic,
            $code,
            matchedDn: $matchedDn,
            controls: $controls,
        );
        $exception->relayedDiagnostic = $diagnostic;

        return $exception;
    }

    /**
     * The deepest DIT ancestor found when the noSuchObject result code was returned; null if no ancestor exists.
     */
    public function getMatchedDn(): ?Dn
    {
        return $this->matchedDn;
    }

    /**
     * The response controls that accompany the result.
     */
    public function controls(): ControlBag
    {
        return $this->controls;
    }

    public function getDiagnostic(): string
    {
        return $this->relayedDiagnostic ?? $this->getMessage();
    }

    /**
     * Get the LDAP result code as a short string (as defined in the LDAP RFC).
     */
    public function getCodeShort(): ?string
    {
        return ResultCode::MEANING_SHORT[$this->getCode()] ?? null;
    }

    /**
     * Get the LDAP result code meaning description (as defined in the LDAP RFC).
     */
    public function getCodeDescription(): ?string
    {
        return ResultCode::MEANING_DESCRIPTION[$this->getCode()] ?? null;
    }

    private function generateMessage(int $resultCode): string
    {
        $message = sprintf('The result code %d was thrown', $resultCode);

        if (isset(ResultCode::MEANING_SHORT[$resultCode])) {
            $message .= sprintf(' (%s)', ResultCode::MEANING_SHORT[$resultCode]);
        }
        if (isset(ResultCode::MEANING_DESCRIPTION[$resultCode])) {
            $message .= '. ' . ResultCode::MEANING_DESCRIPTION[$resultCode];
        }

        return $message;
    }
}
