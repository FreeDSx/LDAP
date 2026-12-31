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

/**
 * Thrown when a write was prepared under a schema that is no longer the stored one.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class OutdatedSchemaException extends RuntimeException implements AnswerableExceptionInterface
{
    private const DIAGNOSTIC = 'The schema of the server has changed. Send the request again to use the new one.';

    public function __construct()
    {
        parent::__construct(
            self::DIAGNOSTIC,
            ResultCode::UNAVAILABLE,
        );
    }

    public function getDiagnostic(): string
    {
        return self::DIAGNOSTIC;
    }
}
