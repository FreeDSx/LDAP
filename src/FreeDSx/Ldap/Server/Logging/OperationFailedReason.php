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

/**
 * Why the server failed to complete a request.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum OperationFailedReason: string
{
    /**
     * The storage could not be reached.
     */
    case StorageUnavailable = 'storage_unavailable';

    /**
     * The storage ran out of the resources it needs.
     */
    case StorageExhausted = 'storage_exhausted';

    /**
     * The server hit an error it has no result code for.
     */
    case UnexpectedError = 'unexpected_error';
}
