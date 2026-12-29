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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message;

use PDOException;
use Throwable;

/**
 * A failure of a query worker, or one it reports, with the error info a driver would give.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class QueryException extends PDOException
{
    /**
     * The SQLSTATE of a connection that could not be made.
     */
    public const NOT_CONNECTED = '08001';

    /**
     * The SQLSTATE of a connection that failed.
     */
    public const CONNECTION_FAILED = '08006';

    /**
     * @param ?array<array-key, mixed> $errorInfo
     */
    public function __construct(
        string $message,
        ?array $errorInfo,
        ?Throwable $previous = null,
    ) {
        parent::__construct(
            $message,
            previous: $previous,
        );
        $this->errorInfo = $errorInfo;
    }
}
