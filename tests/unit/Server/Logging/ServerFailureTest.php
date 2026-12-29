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

namespace Tests\Unit\FreeDSx\Ldap\Server\Logging;

use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\AdminLimitExceededException;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ResponseAlreadySentException;
use FreeDSx\Ldap\Exception\SchemaRuleException;
use FreeDSx\Ldap\Exception\SessionEndedException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Validation\RuleViolation;
use FreeDSx\Ldap\Schema\Validation\SchemaRule;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolations;
use FreeDSx\Ldap\Server\Logging\OperationFailedReason;
use FreeDSx\Ldap\Server\Logging\ServerFailure;
use FreeDSx\Ldap\Server\Logging\SessionEndedReason;
use FreeDSx\Socket\Exception\ConnectionException as SocketException;
use LogicException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\DriverFailure;
use Throwable;

final class ServerFailureTest extends TestCase
{
    #[DataProvider('serverFailureProvider')]
    public function test_a_failure_of_the_server_is_found_with_what_caused_it(
        OperationException $answer,
        OperationFailedReason $reason,
        Throwable $cause,
    ): void {
        $failure = ServerFailure::behind($answer);

        self::assertSame(
            $reason,
            $failure?->reason,
        );
        self::assertSame(
            $cause,
            $failure->cause,
        );
    }

    /**
     * @return iterable<string, array{OperationException, OperationFailedReason, Throwable}>
     */
    public static function serverFailureProvider(): iterable
    {
        $driver = DriverFailure::of(2006);
        $outage = new StorageIoException(
            'The connection to the database was lost.',
            $driver,
        );
        $bug = new LogicException(
            'A bug.',
            0,
            $driver,
        );

        yield 'a storage that cannot be reached' => [
            self::answer(
                ResultCode::UNAVAILABLE,
                $outage,
            ),
            OperationFailedReason::StorageUnavailable,
            $outage,
        ];
        yield 'a storage that cannot be reached, beneath other failures' => [
            self::answer(
                ResultCode::OPERATIONS_ERROR,
                new LogicException(
                    'Wrapped.',
                    0,
                    $outage,
                ),
            ),
            OperationFailedReason::StorageUnavailable,
            $outage,
        ];
        yield 'a storage out of resources' => [
            self::answer(
                ResultCode::BUSY,
                new StorageResourceExhaustedException($driver),
            ),
            OperationFailedReason::StorageExhausted,
            $driver,
        ];
        yield 'an error with no result of its own' => [
            self::answer(
                ResultCode::OTHER,
                $bug,
            ),
            OperationFailedReason::UnexpectedError,
            $bug,
        ];
        yield 'an error answered as unavailable' => [
            self::answer(
                ResultCode::UNAVAILABLE,
                $bug,
            ),
            OperationFailedReason::UnexpectedError,
            $bug,
        ];
        yield 'an error whose answer was already sent' => [
            new ResponseAlreadySentException(
                'Sent.',
                ResultCode::OTHER,
                self::answer(
                    ResultCode::OTHER,
                    $bug,
                ),
            ),
            OperationFailedReason::UnexpectedError,
            $bug,
        ];
    }

    #[DataProvider('otherOutcomeProvider')]
    public function test_any_other_outcome_is_not_a_failure_of_the_server(OperationException $answer): void
    {
        self::assertNull(ServerFailure::behind($answer));
    }

    /**
     * @return iterable<string, array{OperationException}>
     */
    public static function otherOutcomeProvider(): iterable
    {
        yield 'a write that kept conflicting' => [
            self::answer(
                ResultCode::BUSY,
                new StorageBusyException(
                    'Too busy.',
                    DriverFailure::of(1213),
                ),
            ),
        ];
        yield 'a write that kept conflicting, answered as unavailable' => [
            self::answer(
                ResultCode::UNAVAILABLE,
                new StorageBusyException(
                    'Too busy.',
                    DriverFailure::of(1213),
                ),
            ),
        ];
        yield 'an exceeded limit' => [
            self::answer(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                new AdminLimitExceededException('Too many.'),
            ),
        ];
        yield 'an exceeded time limit' => [
            self::answer(ResultCode::TIME_LIMIT_EXCEEDED),
        ];
        yield 'an access refusal' => [
            new AccessDeniedException('Hide HR'),
        ];
        yield 'a refusal with an error beneath it' => [
            self::answer(
                ResultCode::INVALID_CREDENTIALS,
                new LogicException('A malformed value.'),
            ),
        ];
        yield 'a schema violation' => [
            new SchemaRuleException(
                new RuleViolation(
                    SchemaRule::RequiredAttributes,
                    ResultCode::OBJECT_CLASS_VIOLATION,
                    'Missing.',
                ),
                new SchemaViolations(),
            ),
        ];
        yield 'an unsupported critical control' => [
            self::answer(ResultCode::UNAVAILABLE_CRITICAL_EXTENSION),
        ];
        yield 'an unavailable result with nothing beneath it' => [
            self::answer(ResultCode::UNAVAILABLE),
        ];
        yield 'an error another server returned' => [
            OperationException::relayed(
                'Internal error.',
                ResultCode::OTHER,
            ),
        ];
        yield 'a cancelled operation' => [
            self::answer(
                ResultCode::UNAVAILABLE,
                new OperationSignalledException(),
            ),
        ];
        yield 'an ended session' => [
            self::answer(
                ResultCode::UNAVAILABLE,
                new SessionEndedException(SessionEndedReason::Deleted),
            ),
        ];
        yield 'a lost connection to another server' => [
            self::answer(
                ResultCode::UNAVAILABLE,
                new ConnectionException('Lost.'),
            ),
        ];
        yield 'a socket that closed' => [
            self::answer(
                ResultCode::UNAVAILABLE,
                new SocketException('Closed.'),
            ),
        ];
    }

    private static function answer(
        int $resultCode,
        ?Throwable $previous = null,
    ): OperationException {
        return new OperationException(
            'The result could not be completed.',
            $resultCode,
            $previous,
        );
    }
}
