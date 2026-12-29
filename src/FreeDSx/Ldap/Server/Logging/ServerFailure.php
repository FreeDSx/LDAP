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

namespace FreeDSx\Ldap\Server\Logging;

use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnrecoverableExceptionInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Socket\Exception\ConnectionException as SocketException;
use Throwable;

/**
 * What went wrong in the server itself when it failed to complete a request.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerFailure
{
    private function __construct(
        public OperationFailedReason $reason,
        public Throwable $cause,
    ) {}

    /**
     * The server's own failure behind the answer to a request, or null when there is none.
     */
    public static function behind(OperationException $answer): ?self
    {
        return self::storageFailure($answer) ?? self::unexpectedError($answer);
    }

    private static function storageFailure(OperationException $answer): ?self
    {
        for ($failure = $answer; $failure !== null; $failure = $failure->getPrevious()) {
            if ($failure instanceof StorageIoException) {
                return new self(
                    OperationFailedReason::StorageUnavailable,
                    $failure,
                );
            }
            if ($failure instanceof StorageResourceExhaustedException) {
                // Only the driver's own error names what ran out.
                return new self(
                    OperationFailedReason::StorageExhausted,
                    $failure->getPrevious() ?? $failure,
                );
            }
        }

        return null;
    }

    private static function unexpectedError(OperationException $answer): ?self
    {
        $cause = $answer;

        while ($cause instanceof OperationException && self::isServerResult($cause->getCode())) {
            $cause = $cause->getPrevious();
        }

        // Without a cause, the result was relayed or chosen on purpose.
        if ($cause === null || self::isKnownOutcome($cause)) {
            return null;
        }

        return new self(
            OperationFailedReason::UnexpectedError,
            $cause,
        );
    }

    /**
     * Whether a result says the server could not do what was asked, rather than that it refused to.
     */
    private static function isServerResult(int $resultCode): bool
    {
        return $resultCode === ResultCode::OTHER
            || $resultCode === ResultCode::UNAVAILABLE;
    }

    /**
     * Whether a failure has a result of its own, or comes from the session ending or the client giving up.
     */
    private static function isKnownOutcome(Throwable $failure): bool
    {
        return $failure instanceof AnswerableExceptionInterface
            || $failure instanceof UnrecoverableExceptionInterface
            || $failure instanceof OperationSignalledException
            || $failure instanceof SocketException;
    }
}
