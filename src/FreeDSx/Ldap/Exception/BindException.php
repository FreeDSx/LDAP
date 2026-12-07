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

/**
 * Thrown on a failed bind attempt.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class BindException extends Exception
{
    /**
     * The diagnostic message the server answered with, or null when the bind never reached a server.
     */
    private ?string $diagnostic = null;

    /**
     * A failed bind the server answered, keeping the diagnostic message it sent.
     */
    public static function answered(
        string $message,
        int $code,
        string $diagnostic,
    ): self {
        $exception = new self(
            $message,
            $code,
        );
        $exception->diagnostic = $diagnostic;

        return $exception;
    }

    /**
     * Whether a server answered the bind, rather than the client refusing it before sending.
     */
    public function isAnswered(): bool
    {
        return $this->diagnostic !== null;
    }

    /**
     * The diagnostic message the server answered with, empty when it sent none or never answered.
     */
    public function getDiagnostic(): string
    {
        return $this->diagnostic ?? '';
    }
}
