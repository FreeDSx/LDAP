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

namespace FreeDSx\Ldap\Server\Backend\Storage\Exception;

use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\ResultCode;
use Throwable;

/**
 * The backend exhausted its available resources.
 */
final class StorageResourceExhaustedException extends RuntimeException implements AnswerableExceptionInterface
{
    public function __construct(Throwable $previous)
    {
        parent::__construct(
            'The backend storage exhausted its available resources.',
            ResultCode::BUSY,
            $previous,
        );
    }

    public function getDiagnostic(): string
    {
        return 'The backend storage has insufficient resources to complete the operation.';
    }
}
