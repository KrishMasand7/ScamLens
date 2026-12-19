import mongoose from 'mongoose';
import { ScamIncident } from '../models/ScamIncident.js';
import { getDatabaseStatus } from '../config/db.js';
import { ApiError } from '../utils/ApiError.js';

function assertDatabaseConnected() {
  if (getDatabaseStatus() !== 'connected') {
    throw new ApiError(
      503,
      'Database is currently unavailable. Please verify MongoDB connectivity.'
    );
  }
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export async function listIncidents({
  page = 1,
  limit = 20,
  category,
  severity,
  isDemoData,
  search,
}) {
  assertDatabaseConnected();

  const filter = {};
  if (category) filter.scamCategory = category;
  if (severity) filter.severity = severity;
  if (typeof isDemoData === 'boolean') filter.isDemoData = isDemoData;
  if (search) {
    const safeSearch = escapeRegex(search);
    filter.$or = [
      { incidentId: { $regex: safeSearch, $options: 'i' } },
      { incidentTitle: { $regex: safeSearch, $options: 'i' } },
      { description: { $regex: safeSearch, $options: 'i' } },
      { sampleCommunication: { $regex: safeSearch, $options: 'i' } },
    ];
  }

  const skip = (page - 1) * limit;
  const [items, total] = await Promise.all([
    ScamIncident.find(filter)
      .sort({ timestamp: -1, createdAt: -1 })
      .skip(skip)
      .limit(limit)
      .lean(),
    ScamIncident.countDocuments(filter),
  ]);

  return {
    items,
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.ceil(total / limit) || 1,
    },
  };
}

export async function getIncidentById(id) {
  assertDatabaseConnected();

  const query = mongoose.Types.ObjectId.isValid(id)
    ? { $or: [{ _id: id }, { incidentId: id }] }
    : { incidentId: id };

  const incident = await ScamIncident.findOne(query).lean();
  if (!incident) {
    throw new ApiError(404, `Scam incident not found: ${id}`);
  }

  return incident;
}
