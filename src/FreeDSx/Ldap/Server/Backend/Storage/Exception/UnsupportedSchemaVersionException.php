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

use FreeDSx\Ldap\Exception\RuntimeException;

/**
 * Thrown at startup when the database was written by a newer schema than this build understands.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class UnsupportedSchemaVersionException extends RuntimeException {}
